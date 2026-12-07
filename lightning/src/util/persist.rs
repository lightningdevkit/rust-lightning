// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! This module contains a simple key-value store trait [`KVStoreSync`] that
//! allows one to implement the persistence for [`ChannelManager`], [`NetworkGraph`],
//! and [`ChannelMonitor`] all in one place.
//!
//! [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
//! [`NetworkGraph`]: crate::routing::gossip::NetworkGraph

use alloc::sync::Arc;

use bitcoin::hashes::hex::FromHex;
use bitcoin::Txid;

use core::convert::Infallible;
use core::fmt;
use core::fmt::Write as _;
use core::future::Future;
use core::mem;
use core::ops::Deref;
use core::pin::{pin, Pin};
use core::str::FromStr;
use core::task;

use crate::prelude::*;
use crate::{io, log_error};

use crate::chain;
use crate::chain::chaininterface::{BroadcasterInterface, FeeEstimator};
use crate::chain::chainmonitor::Persist;
use crate::chain::channelmonitor::{ChannelMonitor, ChannelMonitorUpdate};
use crate::chain::transaction::OutPoint;
use crate::chain::BlockLocator;
use crate::ln::types::ChannelId;
use crate::sign::{ecdsa::EcdsaChannelSigner, EntropySource, SignerProvider};
use crate::sync::Mutex;
use crate::util::async_poll::{
	dummy_waker, MultiResultFuturePoller, ResultFuture, TwoFutureJoiner,
};
use crate::util::inline_vec::InlineStr;
use crate::util::logger::Logger;
use crate::util::native_async::{FutureSpawner, MaybeSend, MaybeSync};
use crate::util::ser::{Readable, ReadableArgs, Writeable};
use crate::util::wakers::Notifier;

/// The alphabet of characters allowed for namespaces and keys.
pub const KVSTORE_NAMESPACE_KEY_ALPHABET: &str =
	"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";

/// The maximum number of characters namespaces and keys may have.
pub const KVSTORE_NAMESPACE_KEY_MAX_LEN: usize = 120;

/// The primary namespace under which the [`ChannelManager`] will be persisted.
///
/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
pub const CHANNEL_MANAGER_PERSISTENCE_PRIMARY_NAMESPACE: &str = "";
/// The secondary namespace under which the [`ChannelManager`] will be persisted.
///
/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
pub const CHANNEL_MANAGER_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";
/// The key under which the [`ChannelManager`] will be persisted.
///
/// [`ChannelManager`]: crate::ln::channelmanager::ChannelManager
pub const CHANNEL_MANAGER_PERSISTENCE_KEY: &str = "manager";

/// The primary namespace under which [`ChannelMonitor`]s will be persisted.
pub const CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE: &str = "monitors";
/// The secondary namespace under which [`ChannelMonitor`]s will be persisted.
pub const CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";
/// The primary namespace under which [`ChannelMonitorUpdate`]s will be persisted.
pub const CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE: &str = "monitor_updates";
/// The primary namespace under which archived [`ChannelMonitorUpdate`]s will be persisted.
pub const ARCHIVED_CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE: &str =
	"archived_monitor_updates";

/// The primary namespace under which archived [`ChannelMonitor`]s will be persisted.
pub const ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE: &str = "archived_monitors";
/// The secondary namespace under which archived [`ChannelMonitor`]s will be persisted.
pub const ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";

/// The primary namespace under which the [`NetworkGraph`] will be persisted.
///
/// [`NetworkGraph`]: crate::routing::gossip::NetworkGraph
pub const NETWORK_GRAPH_PERSISTENCE_PRIMARY_NAMESPACE: &str = "";
/// The secondary namespace under which the [`NetworkGraph`] will be persisted.
///
/// [`NetworkGraph`]: crate::routing::gossip::NetworkGraph
pub const NETWORK_GRAPH_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";
/// The key under which the [`NetworkGraph`] will be persisted.
///
/// [`NetworkGraph`]: crate::routing::gossip::NetworkGraph
pub const NETWORK_GRAPH_PERSISTENCE_KEY: &str = "network_graph";

/// The primary namespace under which the [`WriteableScore`] will be persisted.
///
/// [`WriteableScore`]: crate::routing::scoring::WriteableScore
pub const SCORER_PERSISTENCE_PRIMARY_NAMESPACE: &str = "";
/// The secondary namespace under which the [`WriteableScore`] will be persisted.
///
/// [`WriteableScore`]: crate::routing::scoring::WriteableScore
pub const SCORER_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";
/// The key under which the [`WriteableScore`] will be persisted.
///
/// [`WriteableScore`]: crate::routing::scoring::WriteableScore
pub const SCORER_PERSISTENCE_KEY: &str = "scorer";

/// The primary namespace under which [`OutputSweeper`] state will be persisted.
///
/// [`OutputSweeper`]: crate::util::sweep::OutputSweeper
pub const OUTPUT_SWEEPER_PERSISTENCE_PRIMARY_NAMESPACE: &str = "";
/// The secondary namespace under which [`OutputSweeper`] state will be persisted.
///
/// [`OutputSweeper`]: crate::util::sweep::OutputSweeper
pub const OUTPUT_SWEEPER_PERSISTENCE_SECONDARY_NAMESPACE: &str = "";
/// The secondary namespace under which [`OutputSweeper`] state will be persisted.
/// The key under which [`OutputSweeper`] state will be persisted.
///
/// [`OutputSweeper`]: crate::util::sweep::OutputSweeper
pub const OUTPUT_SWEEPER_PERSISTENCE_KEY: &str = "output_sweeper";

/// A sentinel value to be prepended to monitors persisted by the [`MonitorUpdatingPersister`].
///
/// This serves to prevent someone from accidentally loading such monitors (which may need
/// updates applied to be current) with another implementation.
pub const MONITOR_UPDATING_PERSISTER_PREPEND_SENTINEL: &[u8] = &[0xFF; 2];

/// The maximum number of stale monitor update removals a single
/// `cleanup_stale_updates_for_monitor_to` call will issue in parallel.
const MAX_PARALLEL_REMOVES: usize = 50;

/// Provides an interface that allows storage and retrieval of persisted values that are associated
/// with given keys.
///
/// In order to avoid collisions the key space is segmented based on the given `primary_namespace`s
/// and `secondary_namespace`s. Implementations of this trait are free to handle them in different
/// ways, as long as per-namespace key uniqueness is asserted.
///
/// Keys and namespaces are required to be valid ASCII strings in the range of
/// [`KVSTORE_NAMESPACE_KEY_ALPHABET`] and no longer than [`KVSTORE_NAMESPACE_KEY_MAX_LEN`]. Empty
/// primary namespaces and secondary namespaces (`""`) are assumed to be a valid, however, if
/// `primary_namespace` is empty, `secondary_namespace` is required to be empty, too. This means
/// that concerns should always be separated by primary namespace first, before secondary
/// namespaces are used. While the number of primary namespaces will be relatively small and is
/// determined at compile time, there may be many secondary namespaces per primary namespace. Note
/// that per-namespace uniqueness needs to also hold for keys *and* namespaces in any given
/// namespace, i.e., conflicts between keys and equally named
/// primary namespaces/secondary namespaces must be avoided.
///
/// **Note:** Users migrating custom persistence backends from the pre-v0.0.117 `KVStorePersister`
/// interface can use a concatenation of `[{primary_namespace}/[{secondary_namespace}/]]{key}` to
/// recover a `key` compatible with the data model previously assumed by `KVStorePersister::persist`.
///
/// For an asynchronous version of this trait, see [`KVStore`].
// Note that updates to documentation on this trait should be copied to the asynchronous version.
pub trait KVStoreSync {
	/// Returns the data stored for the given `primary_namespace`, `secondary_namespace`, and
	/// `key`.
	///
	/// Returns an [`ErrorKind::NotFound`] if the given `key` could not be found in the given
	/// `primary_namespace` and `secondary_namespace`.
	///
	/// [`ErrorKind::NotFound`]: io::ErrorKind::NotFound
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> Result<Vec<u8>, io::Error>;
	/// Persists the given data under the given `key`.
	///
	/// Will create the given `primary_namespace` and `secondary_namespace` if not already present in the store.
	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> Result<(), io::Error>;
	/// Removes any data that had previously been persisted under the given `key`.
	///
	/// If the `lazy` flag is set to `true`, the backend implementation might choose to lazily
	/// remove the given `key` at some point in time after the method returns, e.g., as part of an
	/// eventual batch deletion of multiple keys. As a consequence, subsequent calls to
	/// [`KVStoreSync::list`] might include the removed key until the changes are actually persisted.
	///
	/// Note that while setting the `lazy` flag reduces the I/O burden of multiple subsequent
	/// `remove` calls, it also influences the atomicity guarantees as lazy `remove`s could
	/// potentially get lost on crash after the method returns. Therefore, this flag should only be
	/// set for `remove` operations that can be safely replayed at a later time.
	///
	/// All removal operations must complete in a consistent total order with [`Self::write`]s
	/// to the same key. Whether a removal operation is `lazy` or not, [`Self::write`] operations
	/// to the same key which occur before a removal completes must cancel/overwrite the pending
	/// removal.
	///
	/// Returns successfully if no data will be stored for the given `primary_namespace`,
	/// `secondary_namespace`, and `key`, independently of whether it was present before its
	/// invokation or not.
	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> Result<(), io::Error>;
	/// Returns a list of keys that are stored under the given `secondary_namespace` in
	/// `primary_namespace`.
	///
	/// Returns the keys in arbitrary order, so users requiring a particular order need to sort the
	/// returned keys. Returns an empty list if `primary_namespace` or `secondary_namespace` is unknown.
	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> Result<Vec<String>, io::Error>;
}

/// A wrapper around a [`KVStoreSync`] that implements the [`KVStore`] trait. It is not necessary to use this type
/// directly.
#[derive(Clone)]
pub struct KVStoreSyncWrapper<K: Deref>(pub K)
where
	K::Target: KVStoreSync;

/// This is not exported to bindings users as async is only supported in Rust.
impl<K: Deref> KVStore for KVStoreSyncWrapper<K>
where
	K::Target: KVStoreSync,
{
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, io::Error>> + 'static + MaybeSend {
		let res = self.0.read(primary_namespace, secondary_namespace, key);

		async move { res }
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + MaybeSend {
		let res = self.0.write(primary_namespace, secondary_namespace, key, buf);

		async move { res }
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + MaybeSend {
		let res = self.0.remove(primary_namespace, secondary_namespace, key, lazy);

		async move { res }
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, io::Error>> + 'static + MaybeSend {
		let res = self.0.list(primary_namespace, secondary_namespace);

		async move { res }
	}
}

/// Provides an interface that allows storage and retrieval of persisted values that are associated
/// with given keys.
///
/// In order to avoid collisions the key space is segmented based on the given `primary_namespace`s
/// and `secondary_namespace`s. Implementations of this trait are free to handle them in different
/// ways, as long as per-namespace key uniqueness is asserted.
///
/// Keys and namespaces are required to be valid ASCII strings in the range of
/// [`KVSTORE_NAMESPACE_KEY_ALPHABET`] and no longer than [`KVSTORE_NAMESPACE_KEY_MAX_LEN`]. Empty
/// primary namespaces and secondary namespaces (`""`) are assumed to be a valid, however, if
/// `primary_namespace` is empty, `secondary_namespace` is required to be empty, too. This means
/// that concerns should always be separated by primary namespace first, before secondary
/// namespaces are used. While the number of primary namespaces will be relatively small and is
/// determined at compile time, there may be many secondary namespaces per primary namespace. Note
/// that per-namespace uniqueness needs to also hold for keys *and* namespaces in any given
/// namespace, i.e., conflicts between keys and equally named
/// primary namespaces/secondary namespaces must be avoided.
///
/// **Note:** Users migrating custom persistence backends from the pre-v0.0.117 `KVStorePersister`
/// interface can use a concatenation of `[{primary_namespace}/[{secondary_namespace}/]]{key}` to
/// recover a `key` compatible with the data model previously assumed by `KVStorePersister::persist`.
///
/// For a synchronous version of this trait, see [`KVStoreSync`].
///
/// This is not exported to bindings users as async is only supported in Rust.
// Note that updates to documentation on this trait should be copied to the synchronous version.
pub trait KVStore {
	/// Returns the data stored for the given `primary_namespace`, `secondary_namespace`, and
	/// `key`.
	///
	/// Returns an [`ErrorKind::NotFound`] if the given `key` could not be found in the given
	/// `primary_namespace` and `secondary_namespace`.
	///
	/// [`ErrorKind::NotFound`]: io::ErrorKind::NotFound
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, io::Error>> + 'static + MaybeSend;
	/// Persists the given data under the given `key`.
	///
	/// Note that this is *not* an `async fn`. Rather, the order of multiple writes to the same key
	/// (as defined by the order of the synchronous function calls) needs to be retained while
	/// persisting asynchronously. In other words, if two writes to the same key occur, the state
	/// (as seen by [`Self::read`]) must either see the first write then the second, or only ever
	/// the second, no matter when the futures complete (and must always contain the second write
	/// once the second future completes). The state should never contain the first write after the
	/// second write's future completes, nor should it contain the second write, then contain the
	/// first write at any point thereafter (even if the second write's future hasn't yet
	/// completed).
	///
	/// One way to ensure this requirement is met is by assigning a version number to each write
	/// before returning the future, and then during asynchronous execution, ensuring that the
	/// writes are executed in the correct order.
	///
	/// Note that no ordering requirements exist for writes to different keys.
	///
	/// Will create the given `primary_namespace` and `secondary_namespace` if not already present in the store.
	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + MaybeSend;
	/// Removes any data that had previously been persisted under the given `key`.
	///
	/// If the `lazy` flag is set to `true`, the backend implementation might choose to lazily
	/// remove the given `key` at some point in time after the method returns, e.g., as part of an
	/// eventual batch deletion of multiple keys. As a consequence, subsequent calls to
	/// [`KVStoreSync::list`] might include the removed key until the changes are actually persisted.
	///
	/// Note that similar to [`Self::write`] this is *not* an `async fn`, but rather a sync fn
	/// which defines the order of writes to a given key, but which may complete its operation
	/// asynchronously.
	///
	/// Note that while setting the `lazy` flag reduces the I/O burden of multiple subsequent
	/// `remove` calls, it also influences the atomicity guarantees as lazy `remove`s could
	/// potentially get lost on crash after the method returns. Therefore, this flag should only be
	/// set for `remove` operations that can be safely replayed at a later time.
	///
	/// All removal operations must complete in a consistent total order with [`Self::write`]s
	/// to the same key. Whether a removal operation is `lazy` or not, [`Self::write`] operations
	/// to the same key which occur before a removal completes must cancel/overwrite the pending
	/// removal.
	///
	///
	/// Returns successfully if no data will be stored for the given `primary_namespace`,
	/// `secondary_namespace`, and `key`, independently of whether it was present before its
	/// invokation or not.
	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + MaybeSend;
	/// Returns a list of keys that are stored under the given `secondary_namespace` in
	/// `primary_namespace`.
	///
	/// Returns the keys in arbitrary order, so users requiring a particular order need to sort the
	/// returned keys. Returns an empty list if `primary_namespace` or `secondary_namespace` is unknown.
	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, io::Error>> + 'static + MaybeSend;
}

impl<K> KVStore for K
where
	K: Deref,
	K::Target: KVStore,
{
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, io::Error>> + 'static + MaybeSend {
		self.deref().read(primary_namespace, secondary_namespace, key)
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + MaybeSend {
		self.deref().write(primary_namespace, secondary_namespace, key, buf)
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + MaybeSend {
		self.deref().remove(primary_namespace, secondary_namespace, key, lazy)
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, io::Error>> + 'static + MaybeSend {
		self.deref().list(primary_namespace, secondary_namespace)
	}
}

/// An opaque token used for paginated listing operations.
///
/// This token should be treated as an opaque value by callers. Pass the token returned from
/// one `list_paginated` call to the next call to continue pagination. The internal format
/// is implementation-defined and may change between versions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageToken(String);

impl PageToken {
	/// Creates a new `PageToken` from the given string.
	pub fn new(token: String) -> Self {
		PageToken(token)
	}

	/// Returns the inner string representation of the `PageToken`.
	pub fn as_str(&self) -> &str {
		&self.0
	}
}

impl fmt::Display for PageToken {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		self.0.fmt(f)
	}
}

/// Represents the response from a paginated `list` operation.
///
/// Contains the list of keys and a token for retrieving the next page of results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaginatedListResponse {
	/// A vector of keys, ordered from most recently created to least recently created.
	pub keys: Vec<String>,

	/// A token that can be passed to the next call to continue pagination.
	///
	/// Is `None` if there are no more pages to retrieve.
	pub next_page_token: Option<PageToken>,
}

/// A single key-value pair returned by [`PaginatedKVStoreSync::list_paginated_with_values`] or
/// [`PaginatedKVStore::list_paginated_with_values`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaginatedEntry {
	/// The key the value is stored under.
	pub key: String,

	/// The value stored under `key`.
	pub value: Vec<u8>,
}

/// Represents the response from [`PaginatedKVStoreSync::list_paginated_with_values`] or
/// [`PaginatedKVStore::list_paginated_with_values`].
///
/// Contains the entries of the current page and a token for retrieving the next page of results.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaginatedListWithValuesResponse {
	/// The entries of this page, ordered from most recently created to least recently created.
	pub entries: Vec<PaginatedEntry>,

	/// A token that can be passed to the next call to continue pagination.
	///
	/// Is `None` if there are no more pages to retrieve.
	pub next_page_token: Option<PageToken>,
}

/// Extends [`KVStoreSync`] with paginated key listing in reverse creation order.
///
/// While [`KVStoreSync::list`] returns all keys at once in arbitrary order, this trait adds a
/// [`list_paginated`] method that returns keys in pages ordered from newest to oldest. This is
/// useful when a namespace may contain a large number of keys that would be expensive to retrieve
/// in a single call.
///
/// Namespace and key requirements are inherited from [`KVStoreSync`].
///
/// For an asynchronous version of this trait, see [`PaginatedKVStore`].
///
/// [`list_paginated`]: Self::list_paginated
pub trait PaginatedKVStoreSync: KVStoreSync {
	/// Returns a paginated list of keys that are stored under the given `secondary_namespace` in
	/// `primary_namespace`, ordered from most recently created to least recently created.
	///
	/// Implementations must return keys in reverse creation order (newest first). How creation
	/// order is tracked is implementation-defined (e.g., storing creation timestamps, using an
	/// incrementing ID, or another mechanism). Creation order (not last-updated order) is used
	/// to prevent race conditions during pagination: if keys were ordered by update time, a key
	/// updated mid-pagination could shift position, causing it to be skipped or returned twice
	/// across pages.
	///
	/// If `page_token` is provided, listing continues from where the previous page left off.
	/// If `None`, listing starts from the most recently created entry. The `next_page_token`
	/// in the returned [`PaginatedListResponse`] can be passed to subsequent calls to fetch
	/// the next page.
	///
	/// Implementations must generate a [`PageToken`] that encodes enough information to resume
	/// listing from the correct position. Tokens must remain valid across  multiple calls within
	/// a reasonable timeframe. If the entry referenced by a token has been  deleted,
	/// implementations should resume from the next valid position rather than failing.
	/// Tokens are scoped to a specific `(primary_namespace, secondary_namespace)` pair and should
	/// not be used across different namespace pairs.
	///
	/// Returns an empty list if `primary_namespace` or `secondary_namespace` is unknown or if
	/// there are no more keys to return.
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> Result<PaginatedListResponse, io::Error>;

	/// Returns a paginated list of key-value pairs that are stored under the given
	/// `secondary_namespace` in `primary_namespace`, ordered from most recently created to least
	/// recently created.
	///
	/// This behaves like [`list_paginated`], except that the value stored under each key is returned
	/// alongside it. Page token semantics are identical, and ordering is identical in the absence
	/// of the concurrent changes described below.
	///
	/// The default implementation lists the page and then reads each key individually. A page is
	/// therefore not an atomic snapshot: keys that are removed before their value is read are
	/// omitted from the returned entries. If a listed key is removed and recreated before it is
	/// read, the replacement value may be returned at the original key's position.
	///
	/// Stores that can retrieve a page of keys and values in a single backend operation - such as
	/// SQL-backed stores issuing one query per page - should override this to avoid that per-key
	/// access pattern. Such implementations satisfy the same contract, because a concurrently
	/// removed or created key is either included in the atomically-fetched page or absent from it
	/// entirely.
	///
	/// Stores using the default implementation *MUST* ensure they return errors with
	/// [`io::ErrorKind::NotFound`] in response to [`KVStoreSync::read`] calls which fail due to a
	/// missing entry and *MUST NOT* return errors with [`io::ErrorKind::NotFound`] in case of any
	/// other [`KVStoreSync::read`] failure.
	///
	/// [`list_paginated`]: Self::list_paginated
	fn list_paginated_with_values(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> Result<PaginatedListWithValuesResponse, io::Error> {
		let response = self.list_paginated(primary_namespace, secondary_namespace, page_token)?;

		let mut entries = Vec::with_capacity(response.keys.len());
		for key in response.keys {
			match self.read(primary_namespace, secondary_namespace, &key) {
				Ok(value) => entries.push(PaginatedEntry { key, value }),
				// The key was removed after we listed it, so it's not part of this page.
				Err(e) if e.kind() == io::ErrorKind::NotFound => {},
				Err(e) => return Err(e),
			}
		}

		Ok(PaginatedListWithValuesResponse { entries, next_page_token: response.next_page_token })
	}
}

/// A wrapper around a [`PaginatedKVStoreSync`] that implements the [`PaginatedKVStore`] trait.
/// It is not necessary to use this type directly.
#[derive(Clone)]
pub struct PaginatedKVStoreSyncWrapper<K: Deref>(pub K)
where
	K::Target: PaginatedKVStoreSync;

/// This is not exported to bindings users as async is only supported in Rust.
impl<K: Deref> KVStore for PaginatedKVStoreSyncWrapper<K>
where
	K::Target: PaginatedKVStoreSync,
{
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, io::Error>> + 'static + MaybeSend {
		let res = self.0.read(primary_namespace, secondary_namespace, key);

		async move { res }
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + MaybeSend {
		let res = self.0.write(primary_namespace, secondary_namespace, key, buf);

		async move { res }
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + MaybeSend {
		let res = self.0.remove(primary_namespace, secondary_namespace, key, lazy);

		async move { res }
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, io::Error>> + 'static + MaybeSend {
		let res = self.0.list(primary_namespace, secondary_namespace);

		async move { res }
	}
}

/// This is not exported to bindings users as async is only supported in Rust.
impl<K: Deref> PaginatedKVStore for PaginatedKVStoreSyncWrapper<K>
where
	K::Target: PaginatedKVStoreSync,
{
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, io::Error>> + 'static + MaybeSend {
		let res = self.0.list_paginated(primary_namespace, secondary_namespace, page_token);

		async move { res }
	}

	// Forwarding to the sync method (rather than using the default implementation) preserves any
	// batched override the wrapped store may have.
	fn list_paginated_with_values(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListWithValuesResponse, io::Error>> + MaybeSend
	where
		Self: MaybeSync,
	{
		let res =
			self.0.list_paginated_with_values(primary_namespace, secondary_namespace, page_token);

		async move { res }
	}
}

/// Extends [`KVStore`] with paginated key listing in reverse creation order.
///
/// While [`KVStore::list`] returns all keys at once in arbitrary order, this trait adds a
/// [`list_paginated`] method that returns keys in pages ordered from newest to oldest. This is
/// useful when a namespace may contain a large number of keys that would be expensive to retrieve
/// in a single call.
///
/// Namespace and key requirements are inherited from [`KVStore`].
///
/// For a synchronous version of this trait, see [`PaginatedKVStoreSync`].
///
/// [`list_paginated`]: Self::list_paginated
///
/// This is not exported to bindings users as async is only supported in Rust.
pub trait PaginatedKVStore: KVStore {
	/// Returns a paginated list of keys that are stored under the given `secondary_namespace` in
	/// `primary_namespace`, ordered from most recently created to least recently created.
	///
	/// Implementations must return keys in reverse creation order (newest first). How creation
	/// order is tracked is implementation-defined (e.g., storing creation timestamps, using an
	/// incrementing ID, or another mechanism). Creation order (not last-updated order) is used
	/// to prevent race conditions during pagination: if keys were ordered by update time, a key
	/// updated mid-pagination could shift position, causing it to be skipped or returned twice
	/// across pages.
	///
	/// If `page_token` is provided, listing continues from where the previous page left off.
	/// If `None`, listing starts from the most recently created entry. The `next_page_token`
	/// in the returned [`PaginatedListResponse`] can be passed to subsequent calls to fetch
	/// the next page.
	///
	/// Implementations must generate a [`PageToken`] that encodes enough information to resume
	/// listing from the correct position. Tokens must remain valid across  multiple calls within
	/// a reasonable timeframe. If the entry referenced by a token has been  deleted,
	/// implementations should resume from the next valid position rather than failing.
	/// Tokens are scoped to a specific `(primary_namespace, secondary_namespace)` pair and should
	/// not be used across different namespace pairs.
	///
	/// Returns an empty list if `primary_namespace` or `secondary_namespace` is unknown or if
	/// there are no more keys to return.
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, io::Error>> + 'static + MaybeSend;

	/// Returns a paginated list of key-value pairs that are stored under the given
	/// `secondary_namespace` in `primary_namespace`, ordered from most recently created to least
	/// recently created.
	///
	/// This behaves like [`list_paginated`], except that the value stored under each key is returned
	/// alongside it. Page token semantics are identical, and ordering is identical in the absence
	/// of the concurrent changes described below.
	///
	/// The default implementation lists the page and then reads the corresponding values
	/// concurrently. A page is therefore not an atomic snapshot: keys that are removed before their
	/// value is read are omitted from the returned entries. If a listed key is removed and recreated
	/// before it is read, the replacement value may be returned at the original key's position.
	///
	/// Stores that can retrieve a page of keys and values in a single backend operation - such as
	/// SQL-backed stores issuing one query per page - should override this to avoid that per-key
	/// access pattern. Such implementations satisfy the same contract, because a concurrently
	/// removed or created key is either included in the atomically-fetched page or absent from it
	/// entirely.
	///
	/// Adapters wrapping another [`PaginatedKVStore`] should explicitly forward this method to
	/// preserve a batched override. Otherwise, this default implementation will issue a separate
	/// read for each key. Type-erased adapters must also allow the returned future to borrow the
	/// adapter, as described below.
	///
	/// Note that unlike the other methods on this trait, the returned future is not `'static`, as
	/// the default implementation must borrow the store to read the values after listing completes.
	///
	/// Stores using the default implementation *MUST* ensure they return errors with
	/// [`io::ErrorKind::NotFound`] in response to [`KVStore::read`] calls which fail due to a
	/// missing entry and *MUST NOT* return errors with [`io::ErrorKind::NotFound`] in case of any
	/// other [`KVStore::read`] failure.
	///
	/// [`list_paginated`]: Self::list_paginated
	fn list_paginated_with_values(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListWithValuesResponse, io::Error>> + MaybeSend
	where
		Self: MaybeSync,
	{
		async move {
			let response =
				self.list_paginated(primary_namespace, secondary_namespace, page_token).await?;

			let mut futures = Vec::with_capacity(response.keys.len());
			for key in response.keys {
				let read_fut = self.read(primary_namespace, secondary_namespace, &key);
				futures.push(ResultFuture::Pending(Box::pin(async move { (key, read_fut.await) })));
			}

			let future_results = MultiResultFuturePoller::new(futures).await;
			let mut entries = Vec::with_capacity(future_results.len());
			for (key, result) in future_results {
				match result {
					Ok(value) => entries.push(PaginatedEntry { key, value }),
					// The key was removed after we listed it, so it's not part of this page.
					Err(e) if e.kind() == io::ErrorKind::NotFound => {},
					Err(e) => return Err(e),
				}
			}

			Ok(PaginatedListWithValuesResponse {
				entries,
				next_page_token: response.next_page_token,
			})
		}
	}
}

/// Provides additional interface methods that are required for [`KVStoreSync`]-to-[`KVStoreSync`]
/// data migration.
pub trait MigratableKVStoreSync: KVStoreSync {
	/// Returns *all* known keys as a list of `primary_namespace`, `secondary_namespace`, `key` tuples.
	///
	/// This is useful for migrating data from [`KVStoreSync`] implementation to [`KVStoreSync`]
	/// implementation.
	///
	/// Must exhaustively return all entries known to the store to ensure no data is missed, but
	/// may return the items in arbitrary order.
	fn list_all_keys(&self) -> Result<Vec<(String, String, String)>, io::Error>;
}

/// Provides additional interface methods that are required for [`KVStore`]-to-[`KVStore`]
/// data migration.
///
/// This is not exported to bindings users as async is only supported in Rust.
pub trait MigratableKVStore: KVStore {
	/// Returns *all* known keys as a list of `primary_namespace`, `secondary_namespace`, `key` tuples.
	///
	/// This is useful for migrating data from [`KVStore`] implementation to [`KVStore`]
	/// implementation.
	///
	/// Must exhaustively return all entries known to the store to ensure no data is missed, but
	/// may return the items in arbitrary order.
	fn list_all_keys(
		&self,
	) -> impl Future<Output = Result<Vec<(String, String, String)>, io::Error>> + 'static + MaybeSend;
}

impl<K> MigratableKVStore for K
where
	K: Deref,
	K::Target: MigratableKVStore,
{
	fn list_all_keys(
		&self,
	) -> impl Future<Output = Result<Vec<(String, String, String)>, io::Error>> + 'static + MaybeSend
	{
		self.deref().list_all_keys()
	}
}

/// This is not exported to bindings users as async is only supported in Rust.
impl<K: Deref> MigratableKVStore for KVStoreSyncWrapper<K>
where
	K::Target: MigratableKVStoreSync,
{
	fn list_all_keys(
		&self,
	) -> impl Future<Output = Result<Vec<(String, String, String)>, io::Error>> + 'static + MaybeSend
	{
		let res = self.0.list_all_keys();

		async move { res }
	}
}

type MigrationKey = (String, String, String);

trait MigrationKVStore {
	fn list_all_keys(
		&self,
	) -> impl Future<Output = Result<Vec<MigrationKey>, io::Error>> + MaybeSend;
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, io::Error>> + MaybeSend;
	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), io::Error>> + MaybeSend;
}

struct MigrationKVStoreSyncAdapter<'a, K: ?Sized>(&'a K);

impl<K: MigratableKVStoreSync + ?Sized> MigrationKVStore for MigrationKVStoreSyncAdapter<'_, K> {
	fn list_all_keys(
		&self,
	) -> impl Future<Output = Result<Vec<MigrationKey>, io::Error>> + MaybeSend {
		let res = MigratableKVStoreSync::list_all_keys(self.0);

		async move { res }
	}

	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, io::Error>> + MaybeSend {
		let res = KVStoreSync::read(self.0, primary_namespace, secondary_namespace, key);

		async move { res }
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), io::Error>> + MaybeSend {
		let res = KVStoreSync::write(self.0, primary_namespace, secondary_namespace, key, buf);

		async move { res }
	}
}

struct MigrationKVStoreAsyncAdapter<'a, K: ?Sized>(&'a K);

impl<K: MigratableKVStore + ?Sized> MigrationKVStore for MigrationKVStoreAsyncAdapter<'_, K> {
	fn list_all_keys(
		&self,
	) -> impl Future<Output = Result<Vec<MigrationKey>, io::Error>> + MaybeSend {
		MigratableKVStore::list_all_keys(self.0)
	}

	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, io::Error>> + MaybeSend {
		KVStore::read(self.0, primary_namespace, secondary_namespace, key)
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), io::Error>> + MaybeSend {
		KVStore::write(self.0, primary_namespace, secondary_namespace, key, buf)
	}
}

async fn migrate_kv_store_data_inner<S: MigrationKVStore, T: MigrationKVStore>(
	source_store: S, target_store: T,
) -> Result<(), io::Error> {
	let keys_to_migrate = source_store.list_all_keys().await?;

	for (primary_namespace, secondary_namespace, key) in &keys_to_migrate {
		let data = source_store.read(primary_namespace, secondary_namespace, key).await?;
		target_store.write(primary_namespace, secondary_namespace, key, data).await?;
	}

	Ok(())
}

/// Migrates all data from one store to another.
///
/// This operation assumes that `target_store` is empty, i.e., any data present under copied keys
/// might get overriden. User must ensure `source_store` is not modified during operation,
/// otherwise no consistency guarantees can be given.
///
/// Will abort and return an error if any IO operation fails. Note that in this case the
/// `target_store` might get left in an intermediate state.
pub fn migrate_kv_store_data<S: MigratableKVStoreSync, T: MigratableKVStoreSync>(
	source_store: &mut S, target_store: &mut T,
) -> Result<(), io::Error> {
	poll_sync_future(migrate_kv_store_data_inner(
		MigrationKVStoreSyncAdapter(source_store),
		MigrationKVStoreSyncAdapter(target_store),
	))
}

/// Migrates all data from one asynchronous store to another.
///
/// This operation assumes that `target_store` is empty, i.e., any data present under copied keys
/// might get overriden. User must ensure `source_store` is not modified during operation,
/// otherwise no consistency guarantees can be given.
///
/// Will abort and return an error if any IO operation fails. Note that in this case the
/// `target_store` might get left in an intermediate state.
pub async fn migrate_kv_store_data_async<S: MigratableKVStore, T: MigratableKVStore>(
	source_store: &S, target_store: &T,
) -> Result<(), io::Error> {
	migrate_kv_store_data_inner(
		MigrationKVStoreAsyncAdapter(source_store),
		MigrationKVStoreAsyncAdapter(target_store),
	)
	.await
}

impl<ChannelSigner: EcdsaChannelSigner, K: KVStoreSync + ?Sized> Persist<ChannelSigner> for K {
	// TODO: We really need a way for the persister to inform the user that its time to crash/shut
	// down once these start returning failure.
	// Then we should return InProgress rather than UnrecoverableError, implying we should probably
	// just shut down the node since we're not retrying persistence!

	fn persist_new_channel(
		&self, monitor_name: MonitorName, monitor: &ChannelMonitor<ChannelSigner>,
	) -> chain::ChannelMonitorUpdateStatus {
		// As in the `MonitorUpdatingPersister` implementations, a fresh monitor must not be
		// written under a key which has an archived monitor: archiving the fresh monitor would
		// overwrite the archived one. Because a monitor's key fully determines its channel ID, a
		// channel ID collision with an archived monitor is refused as well, keeping a reused
		// channel ID from reentering the store under a different key.
		let monitor_key = monitor_name.to_key();
		match self.list(
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
		) {
			Ok(archived_keys) => {
				if archived_keys.iter().any(|key| {
					MonitorName::from_str(key).map(|name| name.channel_id()).ok()
						== Some(monitor.channel_id())
				}) {
					return chain::ChannelMonitorUpdateStatus::InProgress;
				}
			},
			Err(_) => return chain::ChannelMonitorUpdateStatus::UnrecoverableError,
		}
		match self.write(
			CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			monitor_key.as_str(),
			monitor.encode(),
		) {
			Ok(()) => chain::ChannelMonitorUpdateStatus::Completed,
			Err(_) => chain::ChannelMonitorUpdateStatus::UnrecoverableError,
		}
	}

	fn update_persisted_channel(
		&self, monitor_name: MonitorName, _update: Option<&ChannelMonitorUpdate>,
		monitor: &ChannelMonitor<ChannelSigner>,
	) -> chain::ChannelMonitorUpdateStatus {
		match self.write(
			CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			monitor_name.to_key().as_str(),
			monitor.encode(),
		) {
			Ok(()) => chain::ChannelMonitorUpdateStatus::Completed,
			Err(_) => chain::ChannelMonitorUpdateStatus::UnrecoverableError,
		}
	}

	fn archive_persisted_channel(&self, monitor_name: MonitorName) {
		let monitor_key = monitor_name.to_key();
		let monitor = match self.read(
			CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			monitor_key.as_str(),
		) {
			Ok(monitor) => monitor,
			Err(_) => return,
		};
		match self.write(
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			monitor_key.as_str(),
			monitor,
		) {
			Ok(()) => {},
			Err(_e) => return,
		};
		let _ = self.remove(
			CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			monitor_key.as_str(),
			true,
		);
	}
}

/// Read previously persisted [`ChannelMonitor`]s from the store.
pub fn read_channel_monitors<K: Deref, ES: EntropySource, SP: SignerProvider>(
	kv_store: K, entropy_source: ES, signer_provider: SP,
) -> Result<Vec<(BlockLocator, ChannelMonitor<SP::EcdsaSigner>)>, io::Error>
where
	K::Target: KVStoreSync,
{
	let mut res = Vec::new();

	for stored_key in kv_store.list(
		CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
		CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
	)? {
		match <Option<(BlockLocator, ChannelMonitor<SP::EcdsaSigner>)>>::read(
			&mut io::Cursor::new(kv_store.read(
				CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
				CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
				&stored_key,
			)?),
			(&entropy_source, &signer_provider),
		) {
			Ok(Some((best_block, channel_monitor))) => {
				let monitor_name = MonitorName::from_str(&stored_key)?;
				if channel_monitor.persistence_key() != monitor_name {
					return Err(io::Error::new(
						io::ErrorKind::InvalidData,
						"ChannelMonitor was stored under the wrong key",
					));
				}

				res.push((best_block, channel_monitor));
			},
			Ok(None) => {},
			Err(_) => {
				return Err(io::Error::new(
					io::ErrorKind::InvalidData,
					"Failed to read ChannelMonitor",
				))
			},
		}
	}
	Ok(res)
}

struct PanicingSpawner;
impl FutureSpawner for PanicingSpawner {
	type E = Infallible;
	type SpawnedFutureResult<O> = Box<dyn Future<Output = Result<O, Infallible>> + Unpin>;
	fn spawn<O, T: Future<Output = O> + MaybeSend + 'static>(
		&self, _: T,
	) -> Self::SpawnedFutureResult<O> {
		unreachable!();
	}
}

fn poll_sync_future<F: Future>(future: F) -> F::Output {
	let mut waker = dummy_waker();
	let mut ctx = task::Context::from_waker(&mut waker);
	match pin!(future).poll(&mut ctx) {
		task::Poll::Ready(result) => result,
		task::Poll::Pending => {
			// In a sync context, we can't wait for the future to complete.
			unreachable!("Sync KVStore-derived futures can not be pending in a sync context");
		},
	}
}

/// Implements [`Persist`] in a way that writes and reads both [`ChannelMonitor`]s and
/// [`ChannelMonitorUpdate`]s.
///
/// # Overview
///
/// The main benefit this provides over the [`KVStoreSync`]'s [`Persist`] implementation is decreased
/// I/O bandwidth and storage churn, at the expense of more IOPS (including listing, reading, and
/// deleting) and complexity. This is because it writes channel monitor differential updates,
/// whereas the other (default) implementation rewrites the entire monitor on each update. For
/// routing nodes, updates can happen many times per second to a channel, and monitors can be tens
/// of megabytes (or more). Updates can be as small as a few hundred bytes.
///
/// Note that monitors written with `MonitorUpdatingPersister` are _not_ backward-compatible with
/// the default [`KVStoreSync`]'s [`Persist`] implementation. They have a prepended byte sequence,
/// [`MONITOR_UPDATING_PERSISTER_PREPEND_SENTINEL`], applied to prevent deserialization with other
/// persisters. This is because monitors written by this struct _may_ have unapplied updates. In
/// order to downgrade, you must ensure that all updates are applied to the monitor, and remove the
/// sentinel bytes.
///
/// # Storing monitors
///
/// Monitors are stored by implementing the [`Persist`] trait, which has two functions:
///
///   - [`Persist::persist_new_channel`], which persists whole [`ChannelMonitor`]s.
///   - [`Persist::update_persisted_channel`], which persists only a [`ChannelMonitorUpdate`]
///
/// Whole [`ChannelMonitor`]s are stored in the [`CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE`],
/// using the familiar encoding of an [`OutPoint`] (e.g., `[SOME-64-CHAR-HEX-STRING]_1`) for v1
/// channels or a [`ChannelId`] (e.g., `[SOME-64-CHAR-HEX-STRING]`) for v2 channels.
///
/// Each [`ChannelMonitorUpdate`] is stored in a dynamic secondary namespace, as follows:
///
///   - primary namespace: [`CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE`]
///   - secondary namespace: [the monitor's encoded outpoint or channel id name]
///
/// Under that secondary namespace, each update is stored with a number string, like `21`, which
/// represents its `update_id` value.
///
/// For example, consider this channel, named for its transaction ID and index, or [`OutPoint`]:
///
///   - Transaction ID: `deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef`
///   - Index: `1`
///
/// Full channel monitors would be stored at a single key:
///
/// `[CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE]/deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1`
///
/// Updates would be stored as follows (with `/` delimiting primary_namespace/secondary_namespace/key):
///
/// ```text
/// [CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE]/deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1/1
/// [CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE]/deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1/2
/// [CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE]/deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1/3
/// ```
/// ... and so on.
///
/// # Reading channel state from storage
///
/// Channel state is reconstructed by loading all stored monitors, along with any stored
/// updates for them, using [`MonitorUpdatingPersister::read_all_channel_monitors_with_updates`].
///
/// # Pruning stale channel updates
///
/// Stale updates are pruned when the consolidation threshold is reached according to `maximum_pending_updates`.
/// Monitor updates in the range between the latest `update_id` and `update_id - maximum_pending_updates`
/// are deleted.
/// The `lazy` flag is used on the [`KVStoreSync::remove`] method, so there are no guarantees that the deletions
/// will complete. However, stale updates are not a problem for data integrity, since updates are
/// only read that are higher than the stored [`ChannelMonitor`]'s `update_id`.
///
/// If you have many stale updates stored (such as after a crash with pending lazy deletes), and
/// would like to get rid of them, consider using the
/// [`MonitorUpdatingPersister::cleanup_stale_updates`] function.
pub struct MonitorUpdatingPersister<
	K: Deref,
	L: Logger,
	ES: EntropySource,
	SP: SignerProvider,
	BI: BroadcasterInterface,
	FE: FeeEstimator,
>(MonitorUpdatingPersisterAsync<KVStoreSyncWrapper<K>, PanicingSpawner, L, ES, SP, BI, FE>)
where
	K::Target: KVStoreSync;

impl<
		K: Deref,
		L: Logger,
		ES: EntropySource,
		SP: SignerProvider,
		BI: BroadcasterInterface,
		FE: FeeEstimator,
	> MonitorUpdatingPersister<K, L, ES, SP, BI, FE>
where
	K::Target: KVStoreSync,
{
	/// Constructs a new [`MonitorUpdatingPersister`].
	///
	/// The `maximum_pending_updates` parameter controls how many updates may be stored before a
	/// [`MonitorUpdatingPersister`] consolidates updates by writing a full monitor. Note that
	/// consolidation will frequently occur with fewer updates than what you set here; this number
	/// is merely the maximum that may be stored. When setting this value, consider that for higher
	/// values of `maximum_pending_updates`:
	///
	///   - [`MonitorUpdatingPersister`] will tend to write more [`ChannelMonitorUpdate`]s than
	/// [`ChannelMonitor`]s, approaching one [`ChannelMonitor`] write for every
	/// `maximum_pending_updates` [`ChannelMonitorUpdate`]s.
	///   - [`MonitorUpdatingPersister`] will issue deletes differently. Lazy deletes will come in
	/// "waves" for each [`ChannelMonitor`] write. A larger `maximum_pending_updates` means bigger,
	/// less frequent "waves."
	///   - [`MonitorUpdatingPersister`] will potentially have more listing to do if you need to run
	/// [`MonitorUpdatingPersister::cleanup_stale_updates`].
	///
	/// Note that you can disable the update-writing entirely by setting `maximum_pending_updates`
	/// to zero, causing this [`Persist`] implementation to behave like the blanket [`Persist`]
	/// implementation for all [`KVStoreSync`]s.
	pub fn new(
		kv_store: K, logger: L, maximum_pending_updates: u64, entropy_source: ES,
		signer_provider: SP, broadcaster: BI, fee_estimator: FE,
	) -> Self {
		// Note that calling the spawner only happens in the `pub(crate)` `spawn_*` methods defined
		// with additional bounds on `MonitorUpdatingPersisterAsync`. Thus its safe to provide a
		// dummy always-panic implementation here.
		MonitorUpdatingPersister(MonitorUpdatingPersisterAsync::new(
			KVStoreSyncWrapper(kv_store),
			PanicingSpawner,
			logger,
			maximum_pending_updates,
			entropy_source,
			signer_provider,
			broadcaster,
			fee_estimator,
		))
	}

	/// Reads all stored channel monitors, along with any stored updates for them.
	pub fn read_all_channel_monitors_with_updates(
		&self,
	) -> Result<Vec<(BlockLocator, ChannelMonitor<SP::EcdsaSigner>)>, io::Error> {
		poll_sync_future(self.0 .0.cleanup_archived_monitor_updates())?;
		let primary = CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE;
		let secondary = CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE;
		let monitor_list = poll_sync_future(self.0 .0.kv_store.list(primary, secondary))?;
		let mut res = Vec::with_capacity(monitor_list.len());
		for monitor_key in monitor_list {
			let read_fut = self.0 .0.maybe_read_channel_monitor_with_updates(monitor_key.as_str());
			if let Some(read_res) = poll_sync_future(read_fut)? {
				res.push(read_res);
			}
		}
		Ok(res)
	}

	/// Read a single channel monitor, along with any stored updates for it.
	///
	/// For `monitor_key`, channel storage keys can be the channel's funding [`OutPoint`], with an
	/// underscore `_` between txid and index for v1 channels. For example, given:
	///
	///   - Transaction ID: `deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef`
	///   - Index: `1`
	///
	/// The correct `monitor_key` would be:
	/// `deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1`
	///
	/// For v2 channels, the hex-encoded [`ChannelId`] is used directly for `monitor_key` instead.
	///
	/// Loading a large number of monitors will be faster if done in parallel. You can use this
	/// function to accomplish this. Take care to limit the number of parallel readers.
	///
	/// Note that this is not sufficient to use on startup: stale updates stored for keys whose
	/// monitor has been archived are only removed by
	/// [`MonitorUpdatingPersister::read_all_channel_monitors_with_updates`].
	pub fn read_channel_monitor_with_updates(
		&self, monitor_key: &str,
	) -> Result<(BlockLocator, ChannelMonitor<SP::EcdsaSigner>), io::Error> {
		poll_sync_future(self.0.read_channel_monitor_with_updates(monitor_key))
	}

	/// Cleans up stale updates for all monitors.
	///
	/// This function works by first listing all monitors, and then for each of them, listing all
	/// updates. The updates that have an `update_id` less than or equal to than the stored monitor
	/// are deleted. The deletion can either be lazy or non-lazy based on the `lazy` flag; this will
	/// be passed to [`KVStoreSync::remove`].
	pub fn cleanup_stale_updates(&self, lazy: bool) -> Result<(), io::Error> {
		poll_sync_future(self.0.cleanup_stale_updates(lazy))
	}
}

impl<
		ChannelSigner: EcdsaChannelSigner,
		K: Deref,
		L: Logger,
		ES: EntropySource,
		SP: SignerProvider,
		BI: BroadcasterInterface,
		FE: FeeEstimator,
	> Persist<ChannelSigner> for MonitorUpdatingPersister<K, L, ES, SP, BI, FE>
where
	K::Target: KVStoreSync,
{
	/// Persists a new channel. This means writing the entire monitor to the
	/// parametrized [`KVStoreSync`].
	fn persist_new_channel(
		&self, monitor_name: MonitorName, monitor: &ChannelMonitor<ChannelSigner>,
	) -> chain::ChannelMonitorUpdateStatus {
		match poll_sync_future(self.0 .0.has_archived_monitor(monitor.channel_id())) {
			Ok(false) => {},
			Ok(true) => {
				log_error!(
					self.0 .0.logger,
					"Refusing to persist new ChannelMonitor {}: an archived ChannelMonitor with \
					the same channel ID exists. Persistence will be left in progress forever and \
					the channel will not be able to make progress.",
					monitor_name
				);
				return chain::ChannelMonitorUpdateStatus::InProgress;
			},
			Err(e) => {
				log_error!(
					self.0 .0.logger,
					"Failed to check for archived ChannelMonitors prior to persisting new \
					ChannelMonitor {}, reason: {}",
					monitor_name,
					e
				);
				return chain::ChannelMonitorUpdateStatus::UnrecoverableError;
			},
		}
		let monitor_bytes = serialize_full_monitor(monitor, self.0 .0.maximum_pending_updates);
		let res = poll_sync_future(self.0 .0.write_new_monitor(monitor_name, monitor_bytes));
		match res {
			Ok(_) => chain::ChannelMonitorUpdateStatus::Completed,
			Err(e) => {
				log_error!(
					self.0 .0.logger,
					"Failed to write ChannelMonitor {}/{}/{} reason: {}",
					CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
					CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
					monitor_name,
					e
				);
				chain::ChannelMonitorUpdateStatus::UnrecoverableError
			},
		}
	}

	/// Persists a channel update, writing only the update to the parameterized [`KVStoreSync`] if possible.
	///
	/// In some cases, this will forward to [`MonitorUpdatingPersister::persist_new_channel`]:
	///
	///   - No full monitor is found in [`KVStoreSync`]
	///   - The number of pending updates exceeds `maximum_pending_updates` as given to [`Self::new`]
	///   - LDK commands re-persisting the entire monitor through this function, specifically when
	///	    `update` is `None`.
	///   - The update is at [`u64::MAX`], indicating an update generated by pre-0.1 LDK.
	fn update_persisted_channel(
		&self, monitor_name: MonitorName, update: Option<&ChannelMonitorUpdate>,
		monitor: &ChannelMonitor<ChannelSigner>,
	) -> chain::ChannelMonitorUpdateStatus {
		let inner = Arc::clone(&self.0 .0);
		let res = poll_sync_future(inner.update_persisted_channel(monitor_name, update, monitor));
		match res {
			Ok(()) => chain::ChannelMonitorUpdateStatus::Completed,
			Err(e) => {
				log_error!(
					self.0 .0.logger,
					"Failed to write ChannelMonitorUpdate {} id {} reason: {}",
					monitor_name,
					update.as_ref().map(|upd| upd.update_id).unwrap_or(0),
					e
				);
				chain::ChannelMonitorUpdateStatus::UnrecoverableError
			},
		}
	}

	fn archive_persisted_channel(&self, monitor_name: MonitorName) {
		poll_sync_future(self.0 .0.archive_persisted_channel(monitor_name));
	}
}

/// A variant of the [`MonitorUpdatingPersister`] which utilizes the async [`KVStore`] and offers
/// async versions of the public accessors.
///
/// Note that async monitor updating is considered beta, and bugs may be triggered by its use.
///
/// Unlike [`MonitorUpdatingPersister`], this does not implement [`Persist`], but is instead used
/// directly by the [`ChainMonitor`] via [`ChainMonitor::new_async_beta`].
///
/// This is not exported to bindings users as async is only supported in Rust.
///
/// [`ChainMonitor`]: crate::chain::chainmonitor::ChainMonitor
/// [`ChainMonitor::new_async_beta`]: crate::chain::chainmonitor::ChainMonitor::new_async_beta
pub struct MonitorUpdatingPersisterAsync<
	K: KVStore,
	S: FutureSpawner,
	L: Logger,
	ES: EntropySource,
	SP: SignerProvider,
	BI: BroadcasterInterface,
	FE: FeeEstimator,
>(Arc<MonitorUpdatingPersisterAsyncInner<K, S, L, ES, SP, BI, FE>>);

struct MonitorUpdatingPersisterAsyncInner<
	K: KVStore,
	S: FutureSpawner,
	L: Logger,
	ES: EntropySource,
	SP: SignerProvider,
	BI: BroadcasterInterface,
	FE: FeeEstimator,
> {
	kv_store: K,
	async_completed_updates: Mutex<Vec<(ChannelId, u64)>>,
	future_spawner: S,
	logger: L,
	maximum_pending_updates: u64,
	entropy_source: ES,
	signer_provider: SP,
	broadcaster: BI,
	fee_estimator: FE,
}

impl<
		K: KVStore,
		S: FutureSpawner,
		L: Logger,
		ES: EntropySource,
		SP: SignerProvider,
		BI: BroadcasterInterface,
		FE: FeeEstimator,
	> MonitorUpdatingPersisterAsync<K, S, L, ES, SP, BI, FE>
{
	/// Constructs a new [`MonitorUpdatingPersisterAsync`].
	///
	/// See [`MonitorUpdatingPersister::new`] for more info.
	pub fn new(
		kv_store: K, future_spawner: S, logger: L, maximum_pending_updates: u64,
		entropy_source: ES, signer_provider: SP, broadcaster: BI, fee_estimator: FE,
	) -> Self {
		MonitorUpdatingPersisterAsync(Arc::new(MonitorUpdatingPersisterAsyncInner {
			kv_store,
			async_completed_updates: Mutex::new(Vec::new()),
			future_spawner,
			logger,
			maximum_pending_updates,
			entropy_source,
			signer_provider,
			broadcaster,
			fee_estimator,
		}))
	}

	/// Reads all stored channel monitors, along with any stored updates for them, in parallel.
	///
	/// Because deserializing large [`ChannelMonitor`]s from forwarding nodes is often CPU-bound,
	/// this uses the [`FutureSpawner`] to parallelize deserialization as well as the IO
	/// operations.
	pub async fn read_all_channel_monitors_with_updates(
		&self,
	) -> Result<Vec<(BlockLocator, ChannelMonitor<SP::EcdsaSigner>)>, io::Error>
	where
		K: MaybeSend + MaybeSync + 'static,
		L: MaybeSend + MaybeSync + 'static,
		ES: MaybeSend + MaybeSync + 'static,
		SP: MaybeSend + MaybeSync + 'static,
		BI: MaybeSend + MaybeSync + 'static,
		FE: MaybeSend + MaybeSync + 'static,
		SP::EcdsaSigner: MaybeSend,
	{
		let primary = CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE;
		let secondary = CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE;
		let monitor_list = self.0.kv_store.list(primary, secondary).await?;
		let mut futures = Vec::with_capacity(monitor_list.len());
		// The cleanup only touches keys which have no live monitor under them, so it cannot
		// interfere with the reads below and is polled alongside them.
		let cleanup = Arc::clone(&self.0);
		futures.push(ResultFuture::Pending(self.0.future_spawner.spawn(async move {
			cleanup.cleanup_archived_monitor_updates().await.map(|()| None)
		})));
		for monitor_key in monitor_list {
			let us = Arc::clone(&self.0);
			futures.push(ResultFuture::Pending(self.0.future_spawner.spawn(async move {
				us.maybe_read_channel_monitor_with_updates(monitor_key.as_str()).await
			})));
		}
		let future_results = MultiResultFuturePoller::new(futures).await;
		let mut res = Vec::with_capacity(future_results.len());
		for result in future_results {
			match result {
				Err(_) => return Err(io::Error::new(io::ErrorKind::Other, "Future was cancelled")),
				Ok(Err(e)) => return Err(e),
				Ok(Ok(Some(read_res))) => res.push(read_res),
				Ok(Ok(None)) => {},
			}
		}
		Ok(res)
	}

	/// Read a single channel monitor, along with any stored updates for it.
	///
	/// For `monitor_key`, channel storage keys can be the channel's funding [`OutPoint`], with an
	/// underscore `_` between txid and index for v1 channels. For example, given:
	///
	///   - Transaction ID: `deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef`
	///   - Index: `1`
	///
	/// The correct `monitor_key` would be:
	/// `deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1`
	///
	/// For v2 channels, the hex-encoded [`ChannelId`] is used directly for `monitor_key` instead.
	///
	/// Note that this is not sufficient to use on startup: stale updates stored for keys whose
	/// monitor has been archived are only removed by
	/// [`Self::read_all_channel_monitors_with_updates`], which also parallelizes reads across
	/// monitors, making it the preferred way to load a large number of monitors. This method is
	/// mostly useful as a utility for reading a single monitor.
	pub async fn read_channel_monitor_with_updates(
		&self, monitor_key: &str,
	) -> Result<(BlockLocator, ChannelMonitor<SP::EcdsaSigner>), io::Error> {
		self.0.read_channel_monitor_with_updates(monitor_key).await
	}

	/// Cleans up stale updates for all monitors.
	///
	/// This function works by first listing all monitors, and then for each of them, listing all
	/// updates. The updates that have an `update_id` less than or equal to than the stored monitor
	/// are deleted. The deletion can either be lazy or non-lazy based on the `lazy` flag; this will
	/// be passed to [`KVStoreSync::remove`].
	pub async fn cleanup_stale_updates(&self, lazy: bool) -> Result<(), io::Error> {
		self.0.cleanup_stale_updates(lazy).await
	}
}

impl<
		K: KVStore + MaybeSend + MaybeSync + 'static,
		S: FutureSpawner,
		L: Logger + MaybeSend + MaybeSync + 'static,
		ES: EntropySource + MaybeSend + MaybeSync + 'static,
		SP: SignerProvider + MaybeSend + MaybeSync + 'static,
		BI: BroadcasterInterface + MaybeSend + MaybeSync + 'static,
		FE: FeeEstimator + MaybeSend + MaybeSync + 'static,
	> MonitorUpdatingPersisterAsync<K, S, L, ES, SP, BI, FE>
where
	SP::EcdsaSigner: MaybeSend + 'static,
{
	pub(crate) fn spawn_async_persist_new_channel(
		&self, monitor_name: MonitorName, monitor: &ChannelMonitor<SP::EcdsaSigner>,
		notifier: Arc<Notifier>,
	) {
		let inner = Arc::clone(&self.0);
		let channel_id = monitor.channel_id();
		let completion = (monitor.channel_id(), monitor.get_latest_update_id());
		let monitor_bytes = serialize_full_monitor(monitor, self.0.maximum_pending_updates);
		let _runs_free = self.0.future_spawner.spawn(async move {
			// The write is only queued once the check for an archived monitor with the same
			// channel ID completes, as a fresh monitor must never alias an archived one. Unlike
			// `spawn_async_update_channel`, which queues its write on the calling thread to ensure
			// writes are well-ordered, this write is queued from the spawned task, so a
			// chain-sync full-monitor write for the same key (e.g. triggered by a block
			// connection racing in the between-spawn-and-poll window) could theoretically be
			// queued first, in which case the watch-time monitor serialized above would win on
			// disk. The window is narrow and a regressed monitor is repaired by replaying blocks
			// on restart; the `ChannelManager` will not queue monitor updates for the channel
			// until this persistence completes.
			match inner.has_archived_monitor(channel_id).await {
				Ok(false) => {},
				Ok(true) => {
					log_error!(
						inner.logger,
						"Refusing to persist new ChannelMonitor {channel_id}: an archived ChannelMonitor with the same channel ID exists. Persistence will be left in progress forever and the channel will not be able to make progress."
					);
					return;
				},
				Err(e) => {
					log_error!(
						inner.logger,
						"Failed to check for archived ChannelMonitors prior to persisting new ChannelMonitor {channel_id}, reason: {e}. The node will now likely stall as this channel will not be able to make progress. You should restart as soon as possible."
					);
					return;
				},
			}
			match inner.write_new_monitor(monitor_name, monitor_bytes).await {
				Ok(()) => {
					inner.async_completed_updates.lock().unwrap().push(completion);
					notifier.notify();
				},
				Err(e) => {
					log_error!(
						inner.logger,
						"Failed to persist new ChannelMonitor {channel_id}: {e}. The node will now likely stall as this channel will not be able to make progress. You should restart as soon as possible.",
					);
				},
			}
		});
	}

	pub(crate) fn spawn_async_update_channel(
		&self, monitor_name: MonitorName, update: Option<&ChannelMonitorUpdate>,
		monitor: &ChannelMonitor<SP::EcdsaSigner>, notifier: Arc<Notifier>,
	) {
		let inner = Arc::clone(&self.0);
		// Note that `update_persisted_channel` is a sync method which calls all the way through to
		// the sync KVStore::write method (which returns a future) to ensure writes are well-ordered
		let future = inner.update_persisted_channel(monitor_name, update, monitor);
		let channel_id = monitor.channel_id();
		let completion = if let Some(update) = update {
			Some((monitor.channel_id(), update.update_id))
		} else {
			None
		};
		let inner = Arc::clone(&self.0);
		let _runs_free = self.0.future_spawner.spawn(async move {
			match future.await {
				Ok(()) => if let Some(completion) = completion {
					inner.async_completed_updates.lock().unwrap().push(completion);
					notifier.notify();
				},
				Err(e) => {
					log_error!(
						inner.logger,
						"Failed to persist new ChannelMonitor {channel_id}: {e}. The node will now likely stall as this channel will not be able to make progress. You should restart as soon as possible.",
					);
				},
			}
		});
	}

	pub(crate) fn spawn_async_archive_persisted_channel(&self, monitor_name: MonitorName) {
		let inner = Arc::clone(&self.0);
		let _runs_free = self.0.future_spawner.spawn(async move {
			inner.archive_persisted_channel(monitor_name).await;
		});
	}

	pub(crate) fn get_and_clear_completed_updates(&self) -> Vec<(ChannelId, u64)> {
		mem::take(&mut *self.0.async_completed_updates.lock().unwrap())
	}
}

trait MaybeSendableFuture: Future<Output = Result<(), io::Error>> + MaybeSend {}
impl<F: Future<Output = Result<(), io::Error>> + MaybeSend> MaybeSendableFuture for F {}

// Serializes a full `ChannelMonitor` snapshot for persistence, prepending the sentinel unless
// monitor updates are disabled entirely.
fn serialize_full_monitor<ChannelSigner: EcdsaChannelSigner>(
	monitor: &ChannelMonitor<ChannelSigner>, maximum_pending_updates: u64,
) -> Vec<u8> {
	let mut monitor_bytes = Vec::with_capacity(
		MONITOR_UPDATING_PERSISTER_PREPEND_SENTINEL.len() + monitor.serialized_length(),
	);
	// If `maximum_pending_updates` is zero, we aren't actually writing monitor updates at all.
	// Thus, there's no need to add the sentinel prefix as the monitor can be read directly from
	// disk without issue.
	if maximum_pending_updates != 0 {
		monitor_bytes.extend_from_slice(MONITOR_UPDATING_PERSISTER_PREPEND_SENTINEL);
	}
	monitor.write(&mut monitor_bytes).unwrap();
	monitor_bytes
}

impl<
		K: KVStore,
		S: FutureSpawner,
		L: Logger,
		ES: EntropySource,
		SP: SignerProvider,
		BI: BroadcasterInterface,
		FE: FeeEstimator,
	> MonitorUpdatingPersisterAsyncInner<K, S, L, ES, SP, BI, FE>
{
	pub async fn read_channel_monitor_with_updates(
		&self, monitor_key: &str,
	) -> Result<(BlockLocator, ChannelMonitor<SP::EcdsaSigner>), io::Error> {
		match self.maybe_read_channel_monitor_with_updates(monitor_key).await? {
			Some(res) => Ok(res),
			None => Err(io::Error::new(
				io::ErrorKind::InvalidData,
				format!(
					"ChannelMonitor {} was stale, with no updates since LDK 0.0.118. \
						It cannot be read by modern versions of LDK, though also does not contain any funds left to sweep. \
						You should manually delete it instead",
					monitor_key,
				),
			)),
		}
	}

	async fn maybe_read_channel_monitor_with_updates(
		&self, monitor_key: &str,
	) -> Result<Option<(BlockLocator, ChannelMonitor<SP::EcdsaSigner>)>, io::Error> {
		let monitor_name = MonitorName::from_str(monitor_key)?;
		let read_future = pin!(self.maybe_read_monitor(&monitor_name, monitor_key));
		let list_future = pin!(self
			.kv_store
			.list(CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE, monitor_key));
		let (read_res, list_res) = TwoFutureJoiner::new(read_future, list_future).await;
		let (best_block, monitor) = match read_res? {
			Some(res) => res,
			None => return Ok(None),
		};
		let current_update_id = monitor.get_latest_update_id();
		let updates: Result<Vec<_>, _> =
			list_res?.into_iter().map(|name| UpdateName::new(name)).collect();
		let mut updates = updates?;
		updates.sort_unstable();
		// Only updates stored contiguously can be replayed -- applying an update past a gap in
		// the stored updates would panic in `update_monitor`, so per the `Persist` contract,
		// updates past such a gap are not replayed and are archived instead. The pre-0.1
		// post-force-close update, identified by a `u64::MAX` `update_id`, is exempt as it never
		// follows the monitor's `update_id`.
		const LEGACY_CLOSED_CHANNEL_UPDATE_ID: u64 = u64::MAX;
		let mut next_update_id = current_update_id.checked_add(1);
		let mut update_futures = Vec::new();
		for (idx, update_name) in
			updates.iter().enumerate().filter(|(_, update)| update.0 > current_update_id)
		{
			let is_legacy_update = update_name.0 == LEGACY_CLOSED_CHANNEL_UPDATE_ID;
			if !is_legacy_update && next_update_id != Some(update_name.0) {
				log_error!(
					self.logger,
					"Found a gap in the stored ChannelMonitorUpdates for monitor {}, archiving updates {} and later",
					monitor_key,
					update_name.as_str(),
				);
				if let Err(e) = self.archive_gapped_updates(monitor_key, &updates[idx..]).await {
					log_error!(
						self.logger,
						"Failed to durably archive the gapped ChannelMonitorUpdates for monitor {}, refusing to restore it: {}. You should restart as soon as possible.",
						monitor_key,
						e
					);
					return Err(e);
				}
				break;
			}
			next_update_id = update_name.0.checked_add(1);
			update_futures.push(ResultFuture::Pending(Box::pin(async move {
				(update_name, self.read_monitor_update(monitor_key, update_name).await)
			})));
		}
		for (update_name, update_res) in MultiResultFuturePoller::new(update_futures).await {
			let update = update_res?;
			if let Err(e) = monitor.update_monitor(
				&update,
				&self.broadcaster,
				&self.fee_estimator,
				&self.logger,
			) {
				// Updates the monitor refused (e.g. because the funding output was already spent
				// on-chain) are persisted anyway, so replaying them here may fail for the same
				// reason the live monitor refused them -- or succeed, if the persisted base
				// monitor predates the chain data that triggered the refusal, as chain-driven
				// full monitor writes are throttled. Either way, the update's steps are applied
				// to the replayed monitor just as they were to the live one, so continue with
				// the remaining updates rather than refusing to restore the monitor. Note the
				// replay only matches the live application modulo chain-data-gated side
				// effects, such as failing back outbound HTLCs after a funding spend.
				log_error!(
					self.logger,
					"Monitor update failed. monitor: {} update: {} reason: {:?}",
					monitor_key,
					update_name.as_str(),
					e
				);
			}
		}
		Ok(Some((best_block, monitor)))
	}

	/// Moves gapped `ChannelMonitorUpdate`s to the archived monitor updates namespace.
	///
	/// The gapped updates can never be replayed, but are preserved for manual disaster recovery
	/// rather than deleted. Archiving them also ensures they cannot be replayed by a later
	/// restore once newly written updates fill the gap, which would leave the monitor ahead of
	/// the `ChannelManager`. The updates are therefore durably quarantined here before the
	/// monitor is restored, and an error is returned if any of them cannot be moved.
	async fn archive_gapped_updates(
		&self, monitor_key: &str, gapped_updates: &[UpdateName],
	) -> Result<(), io::Error> {
		const LEGACY_CLOSED_CHANNEL_UPDATE_ID: u64 = u64::MAX;
		let primary = CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE;
		let archived_primary = ARCHIVED_CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE;
		for update_name in
			gapped_updates.iter().filter(|update| update.0 != LEGACY_CLOSED_CHANNEL_UPDATE_ID)
		{
			let update_bytes =
				match self.kv_store.read(primary, monitor_key, update_name.as_str()).await {
					Ok(update_bytes) => update_bytes,
					Err(e) => {
						log_error!(
							self.logger,
							"Failed to read gapped ChannelMonitorUpdate {}/{}/{}, reason: {}",
							primary,
							monitor_key,
							update_name.as_str(),
							e
						);
						return Err(e);
					},
				};
			if let Err(e) = self
				.kv_store
				.write(archived_primary, monitor_key, update_name.as_str(), update_bytes)
				.await
			{
				log_error!(
					self.logger,
					"Failed to write gapped ChannelMonitorUpdate {}/{}/{}, reason: {}",
					archived_primary,
					monitor_key,
					update_name.as_str(),
					e
				);
				return Err(e);
			}
			// The removal is non-lazy so that the gapped update is durably excluded before the
			// monitor is restored: a lazy removal may be lost on a crash, leaving the gapped
			// update in place where newly written updates filling the gap would cause it to be
			// replayed.
			if let Err(e) =
				self.kv_store.remove(primary, monitor_key, update_name.as_str(), false).await
			{
				log_error!(
					self.logger,
					"Failed to remove gapped ChannelMonitorUpdate {}/{}/{}, reason: {}",
					primary,
					monitor_key,
					update_name.as_str(),
					e
				);
				return Err(e);
			}
		}
		Ok(())
	}

	/// Read a channel monitor.
	async fn maybe_read_monitor(
		&self, monitor_name: &MonitorName, monitor_key: &str,
	) -> Result<Option<(BlockLocator, ChannelMonitor<SP::EcdsaSigner>)>, io::Error> {
		let primary = CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE;
		let secondary = CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE;
		let monitor_bytes = self.kv_store.read(primary, secondary, monitor_key).await?;
		let mut monitor_cursor = io::Cursor::new(monitor_bytes);
		// Discard the sentinel bytes if found.
		if monitor_cursor.get_ref().starts_with(MONITOR_UPDATING_PERSISTER_PREPEND_SENTINEL) {
			monitor_cursor.set_position(MONITOR_UPDATING_PERSISTER_PREPEND_SENTINEL.len() as u64);
		}
		match <Option<(BlockLocator, ChannelMonitor<SP::EcdsaSigner>)>>::read(
			&mut monitor_cursor,
			(&self.entropy_source, &self.signer_provider),
		) {
			Ok(None) => Ok(None),
			Ok(Some((best_block, channel_monitor))) => {
				if channel_monitor.persistence_key() != *monitor_name {
					log_error!(
						self.logger,
						"ChannelMonitor {} was stored under the wrong key!",
						monitor_key,
					);
					Err(io::Error::new(
						io::ErrorKind::InvalidData,
						"ChannelMonitor was stored under the wrong key",
					))
				} else {
					Ok(Some((best_block, channel_monitor)))
				}
			},
			Err(e) => {
				log_error!(
					self.logger,
					"Failed to read ChannelMonitor {}, reason: {}",
					monitor_key,
					e,
				);
				Err(io::Error::new(io::ErrorKind::InvalidData, "Failed to read ChannelMonitor"))
			},
		}
	}

	/// Read a channel monitor update.
	async fn read_monitor_update(
		&self, monitor_key: &str, update_name: &UpdateName,
	) -> Result<ChannelMonitorUpdate, io::Error> {
		let primary = CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE;
		let update_bytes = self.kv_store.read(primary, monitor_key, update_name.as_str()).await?;
		ChannelMonitorUpdate::read(&mut &update_bytes[..]).map_err(|e| {
			log_error!(
				self.logger,
				"Failed to read ChannelMonitorUpdate {}/{}/{}, reason: {}",
				CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
				monitor_key,
				update_name.as_str(),
				e,
			);
			io::Error::new(io::ErrorKind::InvalidData, "Failed to read ChannelMonitorUpdate")
		})
	}

	// Archiving removes a monitor's updates as well, but stores written by prior versions may
	// still hold updates for keys whose monitor was archived. If a new monitor is later persisted
	// under such a key, reading it would apply the archived channel's updates onto it, so they
	// are removed before any monitor is read.
	async fn cleanup_archived_monitor_updates(&self) -> Result<(), io::Error> {
		let archived_primary = ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE;
		let archived_secondary = ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE;
		let monitor_primary = CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE;
		let monitor_secondary = CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE;
		let archived_list_fut = pin!(self.kv_store.list(archived_primary, archived_secondary));
		let live_list_fut = pin!(self.kv_store.list(monitor_primary, monitor_secondary));
		let (archived_list_res, live_list_res) =
			TwoFutureJoiner::new(archived_list_fut, live_list_fut).await;
		let archived_monitor_keys = archived_list_res?;
		let live_monitor_keys = live_list_res?;
		let mut cleanup_futures = Vec::new();
		for monitor_key in archived_monitor_keys {
			if live_monitor_keys.contains(&monitor_key) {
				continue;
			}
			cleanup_futures.push(ResultFuture::Pending(Box::pin(async move {
				self.cleanup_stale_updates_for_monitor_to(&monitor_key, u64::MAX, false).await
			})));
		}
		for cleanup_res in MultiResultFuturePoller::new(cleanup_futures).await {
			cleanup_res?;
		}
		Ok(())
	}

	async fn cleanup_stale_updates(&self, lazy: bool) -> Result<(), io::Error> {
		let primary = CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE;
		let secondary = CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE;
		let monitor_keys = self.kv_store.list(primary, secondary).await?;
		for monitor_key in monitor_keys {
			let monitor_name = MonitorName::from_str(&monitor_key)?;
			let maybe_monitor = self.maybe_read_monitor(&monitor_name, &monitor_key).await?;
			if let Some((_, current_monitor)) = maybe_monitor {
				let latest_update_id = current_monitor.get_latest_update_id();
				self.cleanup_stale_updates_for_monitor_to(&monitor_key, latest_update_id, lazy)
					.await?;
			} else {
				// TODO: Also clean up super stale monitors (created pre-0.0.110 and last updated
				// pre-0.0.119).
			}
		}
		Ok(())
	}

	async fn cleanup_stale_updates_for_monitor_to(
		&self, monitor_key: &str, latest_update_id: u64, lazy: bool,
	) -> Result<(), io::Error> {
		let primary = CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE;
		let updates = self.kv_store.list(primary, monitor_key).await?;
		let mut remove_futures = Vec::with_capacity(MAX_PARALLEL_REMOVES);
		for update in updates {
			let update_name = UpdateName::new(update)?;
			// if the update_id is lower than the stored monitor, delete
			if update_name.0 <= latest_update_id {
				remove_futures.push(ResultFuture::Pending(Box::pin(async move {
					self.kv_store.remove(primary, monitor_key, update_name.as_str(), lazy).await
				})));
				if remove_futures.len() == MAX_PARALLEL_REMOVES {
					for res in MultiResultFuturePoller::new(mem::take(&mut remove_futures)).await {
						res?;
					}
				}
			}
		}
		for res in MultiResultFuturePoller::new(remove_futures).await {
			res?;
		}
		Ok(())
	}

	// Returns whether an archived `ChannelMonitor` exists for the given `ChannelId`.
	//
	// A fresh monitor must never be persisted which aliases an archived monitor: when the fresh
	// monitor is ultimately archived, it would overwrite the archived monitor, defeating the
	// purpose of archiving. Because a monitor's storage key fully determines its channel ID, this
	// also keeps a channel ID whose monitor was archived from reentering the store under a
	// different key.
	async fn has_archived_monitor(&self, channel_id: ChannelId) -> Result<bool, io::Error> {
		let primary = ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE;
		let secondary = ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE;
		let archived_monitor_keys = self.kv_store.list(primary, secondary).await?;
		Ok(archived_monitor_keys.iter().any(|key| {
			MonitorName::from_str(key).map(|name| name.channel_id()).ok() == Some(channel_id)
		}))
	}

	// Queues a write of the given serialized `ChannelMonitor` under the key for `monitor_name`,
	// returning a future for the completion of the write.
	fn write_new_monitor(
		&self, monitor_name: MonitorName, monitor_bytes: Vec<u8>,
	) -> Pin<Box<dyn MaybeSendableFuture<Output = Result<(), io::Error>> + 'static>> {
		let monitor_key = monitor_name.to_key();
		// Note that this is NOT an async function, but rather calls the *sync* KVStore write
		// method, allowing it to do its queueing immediately, and then return a future for the
		// completion of the write. This ensures monitor persistence ordering is preserved.
		let primary = CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE;
		let secondary = CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE;
		// There's no real reason why this needs to be boxed, but dropping it rams into the "hidden
		// type for impl... captures lifetime that does not appear in bounds" issue. This can
		// trivially be dropped once we upgrade to edition 2024/MSRV 1.85.
		Box::pin(self.kv_store.write(primary, secondary, monitor_key.as_str(), monitor_bytes))
	}

	fn update_persisted_channel<'a, ChannelSigner: EcdsaChannelSigner + 'a>(
		self: Arc<Self>, monitor_name: MonitorName, update: Option<&ChannelMonitorUpdate>,
		monitor: &ChannelMonitor<ChannelSigner>,
	) -> impl Future<Output = Result<(), io::Error>> + 'a
	where
		Self: 'a,
	{
		const LEGACY_CLOSED_CHANNEL_UPDATE_ID: u64 = u64::MAX;
		let mut res_a = None;
		let mut res_b = None;
		let mut res_c = None;
		if let Some(update) = update {
			let persist_update = update.update_id != LEGACY_CLOSED_CHANNEL_UPDATE_ID
				&& self.maximum_pending_updates != 0
				&& update.update_id % self.maximum_pending_updates != 0;
			if persist_update {
				let monitor_key = monitor_name.to_key();
				let update_name = UpdateName::from(update.update_id);
				let primary = CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE;
				// Note that this is NOT an async function, but rather calls the *sync* KVStore
				// write method, allowing it to do its queueing immediately, and then return a
				// future for the completion of the write. This ensures monitor persistence
				// ordering is preserved.
				let encoded = update.encode();
				res_a = Some(async move {
					self.kv_store
						.write(primary, monitor_key.as_str(), update_name.as_str(), encoded)
						.await
				});
			} else {
				// We could write this update, but it meets criteria of our design that calls for a full monitor write.
				// Note that this is NOT an async function, but rather calls the *sync* KVStore
				// write method, allowing it to do its queueing immediately, and then return a
				// future for the completion of the write. This ensures monitor persistence
				// ordering is preserved. This, thus, must happen before any await we do below.
				let monitor_bytes = serialize_full_monitor(monitor, self.maximum_pending_updates);
				let write_fut = self.write_new_monitor(monitor_name, monitor_bytes);
				let latest_update_id = monitor.get_latest_update_id();

				res_b = Some(async move {
					let write_status = write_fut.await;
					if let Ok(()) = write_status {
						if latest_update_id == LEGACY_CLOSED_CHANNEL_UPDATE_ID {
							let monitor_key = monitor_name.to_key();
							self.cleanup_stale_updates_for_monitor_to(
								monitor_key.as_str(),
								latest_update_id,
								true,
							)
							.await?;
						} else {
							let end = latest_update_id;
							let start = end.saturating_sub(self.maximum_pending_updates);
							self.cleanup_in_range(monitor_name, start, end).await;
						}
					}

					write_status
				});
			}
		} else {
			// There is no update given, so we must persist a new monitor.
			// Note that this is NOT an async function, but rather calls the *sync* KVStore write
			// method, allowing it to do its queueing immediately, and then return a future for the
			// completion of the write. This ensures monitor persistence ordering is preserved.
			let monitor_bytes = serialize_full_monitor(monitor, self.maximum_pending_updates);
			res_c = Some(self.write_new_monitor(monitor_name, monitor_bytes));
		}
		async move {
			// Complete any pending future(s). Note that to keep one return type we have to end
			// with a single async move block that we return, rather than trying to return the
			// individual futures themselves.
			if let Some(a) = res_a {
				a.await?;
			}
			if let Some(b) = res_b {
				b.await?;
			}
			if let Some(c) = res_c {
				c.await?;
			}
			Ok(())
		}
	}

	async fn archive_persisted_channel(&self, monitor_name: MonitorName) {
		let monitor_key = monitor_name.to_key();
		let monitor = match self.read_channel_monitor_with_updates(monitor_key.as_str()).await {
			Ok((_best_block, monitor)) => monitor,
			Err(_) => return,
		};
		let primary = ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE;
		let secondary = ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE;
		let key = monitor_key.as_str();
		match self.kv_store.write(primary, secondary, key, monitor.encode()).await {
			Ok(()) => {},
			Err(_e) => return,
		};
		let primary = CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE;
		let secondary = CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE;
		// The removal of the live monitor is non-lazy so that it completes as part of the archive
		// rather than being subject to a lazy deletion that may get lost on a crash. Otherwise,
		// the update removals below could be durable while the monitor removal is lost, leaving a
		// stale monitor behind that would be reloaded on the next startup.
		if let Err(e) = self.kv_store.remove(primary, secondary, key, false).await {
			log_error!(
				self.logger,
				"Failed to remove live monitor for archived channel {}, reason: {}",
				key,
				e
			);
		}
		// The archived monitor has all stored updates applied, so drop them too, rather than
		// leaving them orphaned under the key. The removal here is lazy, as any updates left
		// behind when it is lost are removed by `cleanup_archived_monitor_updates` on the next
		// startup, which the non-lazy removal above keeps a stale live monitor from blocking. A
		// failure here is only logged.
		// Note that once the archived write above completes, `persist_new_channel` will refuse to
		// persist a fresh monitor under this key, so the updates removed here cannot be replayed
		// onto a fresh monitor.
		if let Err(e) = self.cleanup_stale_updates_for_monitor_to(key, u64::MAX, true).await {
			log_error!(
				self.logger,
				"Failed to remove stored updates for archived monitor {}, reason: {}",
				key,
				e
			);
		}
	}

	// Cleans up monitor updates for given monitor in range `start..=end`.
	async fn cleanup_in_range(&self, monitor_name: MonitorName, start: u64, end: u64) {
		let monitor_key = monitor_name.to_key();
		for update_id in start..=end {
			let update_name = UpdateName::from(update_id);
			let primary = CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE;
			let key = monitor_key.as_str();
			let res = self.kv_store.remove(primary, key, update_name.as_str(), true).await;
			if let Err(e) = res {
				log_error!(
					self.logger,
					"Failed to clean up channel monitor updates for monitor {}, reason: {}",
					monitor_key.as_str(),
					e
				);
			};
		}
	}
}

/// A struct representing a name for a channel monitor.
///
/// `MonitorName` is primarily used within the [`MonitorUpdatingPersister`]
/// in functions that store or retrieve [`ChannelMonitor`] snapshots.
/// It provides a consistent way to generate a unique key for channel
/// monitors based on the channel's funding [`OutPoint`] for v1 channels or
/// [`ChannelId`] for v2 channels. Use [`ChannelMonitor::persistence_key`] to
/// obtain the correct `MonitorName`.
///
/// While users of the Lightning Dev Kit library generally won't need
/// to interact with [`MonitorName`] directly, it can be useful for:
/// - Custom persistence implementations
/// - Debugging or logging channel monitor operations
/// - Extending the functionality of the `MonitorUpdatingPersister`
///
/// # Examples
///
/// ```
/// use std::str::FromStr;
///
/// use bitcoin::Txid;
/// use bitcoin::hashes::hex::FromHex;
///
/// use lightning::util::persist::MonitorName;
/// use lightning::chain::transaction::OutPoint;
/// use lightning::ln::types::ChannelId;
///
/// // v1 channel
/// let outpoint = OutPoint {
///	 txid: Txid::from_str("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef").unwrap(),
///	 index: 1,
/// };
/// let monitor_name = MonitorName::V1Channel(outpoint);
/// assert_eq!(&monitor_name.to_string(), "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1");
///
/// // v2 channel
/// let channel_id = ChannelId(<[u8; 32]>::from_hex("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef").unwrap());
/// let monitor_name = MonitorName::V2Channel(channel_id);
/// assert_eq!(&monitor_name.to_string(), "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
///
/// // Using MonitorName to generate a storage key
/// let storage_key = format!("channel_monitors/{}", monitor_name);
/// ```
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum MonitorName {
	/// The outpoint of the channel's funding transaction.
	V1Channel(OutPoint),

	/// The id of the channel produced by [`ChannelId::v2_from_revocation_basepoints`].
	V2Channel(ChannelId),
}

impl MonitorName {
	/// The maximum length of the storage key for a `MonitorName`, i.e., a hex-encoded transaction
	/// ID, a separator, and the decimal digits of a `u16` output index.
	///
	/// Keys are built in a buffer with this much space available inline, so a longer key would
	/// simply spill onto the heap rather than fail to build.
	const KEY_MAX_LEN: usize = 64 + 1 + 5;

	/// Attempts to construct a `MonitorName` from a storage key returned by [`KVStoreSync::list`].
	///
	/// This is useful when you need to reconstruct the original data the key represents.
	fn from_str(monitor_key: &str) -> Result<Self, io::Error> {
		let mut parts = monitor_key.splitn(2, '_');
		let id = parts
			.next()
			.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Empty stored key"))?;

		if let Some(part) = parts.next() {
			let txid = Txid::from_str(id).map_err(|_| {
				io::Error::new(io::ErrorKind::InvalidData, "Invalid tx ID in stored key")
			})?;
			let index: u16 = part.parse().map_err(|_| {
				io::Error::new(io::ErrorKind::InvalidData, "Invalid tx index in stored key")
			})?;
			let outpoint = OutPoint { txid, index };
			Ok(MonitorName::V1Channel(outpoint))
		} else {
			let bytes = <[u8; 32]>::from_hex(id).map_err(|_| {
				io::Error::new(io::ErrorKind::InvalidData, "Invalid channel ID in stored key")
			})?;
			Ok(MonitorName::V2Channel(ChannelId(bytes)))
		}
	}

	/// Returns the [`ChannelId`] of the channel a monitor stored under this name belongs to.
	///
	/// A monitor is stored under [`MonitorName::V1Channel`] only if its channel ID is derived from
	/// its funding outpoint, and under [`MonitorName::V2Channel`] otherwise, so the channel ID is
	/// fully determined by the name.
	fn channel_id(self) -> ChannelId {
		match self {
			MonitorName::V1Channel(outpoint) => ChannelId::v1_from_funding_outpoint(outpoint),
			MonitorName::V2Channel(channel_id) => channel_id,
		}
	}

	/// Returns the storage key for this `MonitorName` without allocating.
	///
	/// The result matches the [`Display`] representation, but is written into a buffer which is
	/// large enough to hold any key inline rather than onto the heap.
	///
	/// [`Display`]: core::fmt::Display
	pub(crate) fn to_key(self) -> InlineStr<{ Self::KEY_MAX_LEN }> {
		let mut key = InlineStr::new();
		// Writing to an `InlineStr` cannot fail, but if it somehow did we'd be storing a monitor
		// under a truncated key, potentially losing funds, so make sure we never do so.
		write!(&mut key, "{}", self).expect("Writing to an InlineStr cannot fail");
		debug_assert!(key.as_str().len() <= Self::KEY_MAX_LEN);
		key
	}
}

const _: () = assert!(MonitorName::KEY_MAX_LEN <= KVSTORE_NAMESPACE_KEY_MAX_LEN);

impl core::fmt::Display for MonitorName {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> Result<(), core::fmt::Error> {
		match self {
			MonitorName::V1Channel(outpoint) => {
				write!(f, "{}_{}", outpoint.txid, outpoint.index)
			},
			MonitorName::V2Channel(channel_id) => {
				write!(f, "{}", channel_id)
			},
		}
	}
}

/// A struct representing a name for a channel monitor update.
///
/// [`UpdateName`] is primarily used within the [`MonitorUpdatingPersister`] in
/// functions that store or retrieve partial updates to channel monitors. It
/// provides a consistent way to generate and parse unique identifiers for
/// monitor updates based on their sequence number.
///
/// The name is derived from the update's sequence ID, which is a monotonically
/// increasing u64 value. This format allows for easy ordering of updates and
/// efficient storage and retrieval in key-value stores.
///
/// # Usage
///
/// While users of the Lightning Dev Kit library generally won't need to
/// interact with `UpdateName` directly, it still can be useful for custom
/// persistence implementations. The u64 value is the update_id that can be
/// compared with [ChannelMonitor::get_latest_update_id] to check if this update
/// has been applied to the channel monitor or not, which is useful for pruning
/// stale channel monitor updates off persistence.
///
/// # Examples
///
/// ```
/// use lightning::util::persist::UpdateName;
///
/// let update_id: u64 = 42;
/// let update_name = UpdateName::from(update_id);
/// assert_eq!(update_name.as_str(), "42");
///
/// // Using UpdateName to generate a storage key
/// let monitor_name = "some_monitor_name";
/// let storage_key = format!("channel_monitor_updates/{}/{}", monitor_name, update_name.as_str());
/// ```
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UpdateName(pub u64, InlineStr<{ UpdateName::MAX_LEN }>);

impl UpdateName {
	/// The maximum length of the string representation of an `UpdateName`, i.e., the number of
	/// decimal digits in `u64::MAX`.
	///
	/// Names are built in a buffer with this much space available inline, so a longer name would
	/// simply spill onto the heap rather than fail to build.
	const MAX_LEN: usize = 20;

	/// Constructs an [`UpdateName`], after verifying that an update sequence ID
	/// can be derived from the given `name`.
	pub fn new(name: String) -> Result<Self, io::Error> {
		match name.parse::<u64>() {
			Ok(u) => Ok(u.into()),
			Err(_) => {
				Err(io::Error::new(io::ErrorKind::InvalidData, "cannot parse u64 from update name"))
			},
		}
	}

	/// Convert this update name to a string slice.
	///
	/// This method is particularly useful when you need to use the update name
	/// as part of a key in a key-value store or when logging.
	///
	/// # Examples
	///
	/// ```
	/// use lightning::util::persist::UpdateName;
	///
	/// let update_name = UpdateName::from(42);
	/// assert_eq!(update_name.as_str(), "42");
	/// ```
	pub fn as_str(&self) -> &str {
		self.1.as_str()
	}
}

impl From<u64> for UpdateName {
	/// Creates an `UpdateName` from a `u64`.
	///
	/// This is typically used when you need to generate a storage key or
	/// identifier
	/// for a new channel monitor update.
	///
	/// # Examples
	///
	/// ```
	/// use lightning::util::persist::UpdateName;
	///
	/// let update_id: u64 = 42;
	/// let update_name = UpdateName::from(update_id);
	/// assert_eq!(update_name.as_str(), "42");
	/// ```
	fn from(value: u64) -> Self {
		let mut name = InlineStr::new();
		// Writing to an `InlineStr` cannot fail, but if it somehow did we'd be storing a monitor
		// update under a truncated name, potentially losing funds, so make sure we never do so.
		write!(&mut name, "{}", value).expect("Writing to an InlineStr cannot fail");
		debug_assert!(name.as_str().len() <= Self::MAX_LEN);
		Self(value, name)
	}
}

const _: () = assert!(UpdateName::MAX_LEN <= KVSTORE_NAMESPACE_KEY_MAX_LEN);

#[cfg(test)]
mod tests {
	use super::*;
	use crate::chain::channelmonitor::ChannelMonitorUpdateStep;
	use crate::chain::ChannelMonitorUpdateStatus;
	use crate::events::ClosureReason;
	use crate::ln::functional_test_utils::*;
	use crate::ln::msgs::BaseMessageHandler;
	use crate::sync::Arc;
	use crate::util::test_channel_signer::TestChannelSigner;
	use crate::util::test_utils::{self, TestStore};
	use bitcoin::hashes::hex::FromHex;
	use bitcoin::hashes::Hash;
	use core::cmp;

	const EXPECTED_UPDATES_PER_PAYMENT: u64 = 5;

	// A store that lists a key whose read fails after the page is listed.
	struct ReadErrorStore {
		failed_key: &'static str,
		error_kind: io::ErrorKind,
	}

	impl KVStoreSync for ReadErrorStore {
		fn read(
			&self, _primary_namespace: &str, _secondary_namespace: &str, key: &str,
		) -> Result<Vec<u8>, io::Error> {
			if key == self.failed_key {
				Err(io::Error::new(self.error_kind, "read failed"))
			} else {
				Ok(vec![7u8; 4])
			}
		}

		fn write(
			&self, _primary_namespace: &str, _secondary_namespace: &str, _key: &str, _buf: Vec<u8>,
		) -> Result<(), io::Error> {
			unreachable!()
		}

		fn remove(
			&self, _primary_namespace: &str, _secondary_namespace: &str, _key: &str, _lazy: bool,
		) -> Result<(), io::Error> {
			unreachable!()
		}

		fn list(
			&self, _primary_namespace: &str, _secondary_namespace: &str,
		) -> Result<Vec<String>, io::Error> {
			unreachable!()
		}
	}

	impl PaginatedKVStoreSync for ReadErrorStore {
		fn list_paginated(
			&self, _primary_namespace: &str, _secondary_namespace: &str,
			_page_token: Option<PageToken>,
		) -> Result<PaginatedListResponse, io::Error> {
			let keys = vec!["first".to_string(), self.failed_key.to_string(), "second".to_string()];
			Ok(PaginatedListResponse { keys, next_page_token: None })
		}
	}

	#[test]
	fn list_paginated_with_values_skips_removed_keys() {
		let store = ReadErrorStore { failed_key: "removed", error_kind: io::ErrorKind::NotFound };
		let response = store.list_paginated_with_values("ns", "sub", None).unwrap();

		let expected = vec![
			PaginatedEntry { key: "first".to_string(), value: vec![7u8; 4] },
			PaginatedEntry { key: "second".to_string(), value: vec![7u8; 4] },
		];
		assert_eq!(response.entries, expected);
		assert!(response.next_page_token.is_none());
	}

	#[test]
	fn list_paginated_with_values_propagates_read_errors() {
		let store =
			ReadErrorStore { failed_key: "denied", error_kind: io::ErrorKind::PermissionDenied };
		let error = store.list_paginated_with_values("ns", "sub", None).unwrap_err();

		assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
	}

	// An async counterpart of `ReadErrorStore` that relies on the default
	// `PaginatedKVStore::list_paginated_with_values` implementation.
	struct AsyncReadErrorStore(ReadErrorStore);

	impl KVStore for AsyncReadErrorStore {
		fn read(
			&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
		) -> impl Future<Output = Result<Vec<u8>, io::Error>> + 'static + MaybeSend {
			let res = self.0.read(primary_namespace, secondary_namespace, key);
			async move { res }
		}

		fn write(
			&self, _primary_namespace: &str, _secondary_namespace: &str, _key: &str, _buf: Vec<u8>,
		) -> impl Future<Output = Result<(), io::Error>> + 'static + MaybeSend {
			async move { unreachable!() }
		}

		fn remove(
			&self, _primary_namespace: &str, _secondary_namespace: &str, _key: &str, _lazy: bool,
		) -> impl Future<Output = Result<(), io::Error>> + 'static + MaybeSend {
			async move { unreachable!() }
		}

		fn list(
			&self, _primary_namespace: &str, _secondary_namespace: &str,
		) -> impl Future<Output = Result<Vec<String>, io::Error>> + 'static + MaybeSend {
			async move { unreachable!() }
		}
	}

	impl PaginatedKVStore for AsyncReadErrorStore {
		fn list_paginated(
			&self, primary_namespace: &str, secondary_namespace: &str,
			page_token: Option<PageToken>,
		) -> impl Future<Output = Result<PaginatedListResponse, io::Error>> + 'static + MaybeSend
		{
			let res = self.0.list_paginated(primary_namespace, secondary_namespace, page_token);
			async move { res }
		}
	}

	#[test]
	fn async_list_paginated_with_values_skips_removed_keys() {
		let store = AsyncReadErrorStore(ReadErrorStore {
			failed_key: "removed",
			error_kind: io::ErrorKind::NotFound,
		});
		let future = PaginatedKVStore::list_paginated_with_values(&store, "ns", "sub", None);
		let response = poll_sync_future(future).unwrap();

		let expected = vec![
			PaginatedEntry { key: "first".to_string(), value: vec![7u8; 4] },
			PaginatedEntry { key: "second".to_string(), value: vec![7u8; 4] },
		];
		assert_eq!(response.entries, expected);
		assert!(response.next_page_token.is_none());
	}

	#[test]
	fn async_list_paginated_with_values_propagates_read_errors() {
		let store = AsyncReadErrorStore(ReadErrorStore {
			failed_key: "denied",
			error_kind: io::ErrorKind::PermissionDenied,
		});
		let future = PaginatedKVStore::list_paginated_with_values(&store, "ns", "sub", None);
		let error = poll_sync_future(future).unwrap_err();

		assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
	}

	#[test]
	fn converts_u64_to_update_name() {
		assert_eq!(UpdateName::from(0).as_str(), "0");
		assert_eq!(UpdateName::from(21).as_str(), "21");
		assert_eq!(UpdateName::from(u64::MAX).as_str(), "18446744073709551615");
	}

	#[test]
	fn bad_update_name_fails() {
		assert!(UpdateName::new("deadbeef".to_string()).is_err());
		assert!(UpdateName::new("-1".to_string()).is_err());
	}

	#[test]
	fn creates_monitor_from_outpoint() {
		let monitor_name = MonitorName::V1Channel(OutPoint {
			txid: Txid::from_str(
				"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
			)
			.unwrap(),
			index: 1,
		});
		assert_eq!(
			&monitor_name.to_string(),
			"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_1"
		);
		assert_eq!(monitor_name.to_key().as_str(), monitor_name.to_string());

		// The longest `MonitorName` there is, i.e., the one which fills its key buffer exactly.
		let monitor_name = MonitorName::V1Channel(OutPoint {
			txid: Txid::from_str(
				"f33dbeeff33dbeeff33dbeeff33dbeeff33dbeeff33dbeeff33dbeeff33dbeef",
			)
			.unwrap(),
			index: u16::MAX,
		});
		assert_eq!(
			&monitor_name.to_string(),
			"f33dbeeff33dbeeff33dbeeff33dbeeff33dbeeff33dbeeff33dbeeff33dbeef_65535"
		);
		assert_eq!(monitor_name.to_key().as_str(), monitor_name.to_string());
		assert_eq!(monitor_name.to_key().as_str().len(), MonitorName::KEY_MAX_LEN);
	}

	#[test]
	fn creates_monitor_from_channel_id() {
		let monitor_name = MonitorName::V2Channel(ChannelId(
			<[u8; 32]>::from_hex(
				"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
			)
			.unwrap(),
		));
		assert_eq!(
			&monitor_name.to_string(),
			"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
		);
		assert_eq!(monitor_name.to_key().as_str(), monitor_name.to_string());
	}

	#[test]
	fn update_name_fills_buffer_at_u64_max() {
		assert_eq!(UpdateName::from(u64::MAX).as_str().len(), UpdateName::MAX_LEN);
	}

	#[test]
	fn fails_parsing_monitor_name() {
		assert!(MonitorName::from_str(
			"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_"
		)
		.is_err());
		assert!(MonitorName::from_str(
			"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_65536"
		)
		.is_err());
		assert!(MonitorName::from_str(
			"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef_21"
		)
		.is_err());
	}

	// Exercise the `MonitorUpdatingPersister` with real channels and payments.
	fn do_persister_with_real_monitors(max_pending_updates_0: u64, max_pending_updates_1: u64) {
		let chanmon_cfgs = create_chanmon_cfgs(4);
		let kv_store_0 = TestStore::new(false);
		let persister_0 = MonitorUpdatingPersister::new(
			&kv_store_0,
			&chanmon_cfgs[0].logger,
			max_pending_updates_0,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].fee_estimator,
		);
		let kv_store_1 = TestStore::new(false);
		let persister_1 = MonitorUpdatingPersister::new(
			&kv_store_1,
			&chanmon_cfgs[1].logger,
			max_pending_updates_1,
			&chanmon_cfgs[1].keys_manager,
			&chanmon_cfgs[1].keys_manager,
			&chanmon_cfgs[1].tx_broadcaster,
			&chanmon_cfgs[1].fee_estimator,
		);
		let mut node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let chain_mon_0 = test_utils::TestChainMonitor::new(
			Some(&chanmon_cfgs[0].chain_source),
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].logger,
			&chanmon_cfgs[0].fee_estimator,
			&persister_0,
			&chanmon_cfgs[0].keys_manager,
		);
		let chain_mon_1 = test_utils::TestChainMonitor::new(
			Some(&chanmon_cfgs[1].chain_source),
			&chanmon_cfgs[1].tx_broadcaster,
			&chanmon_cfgs[1].logger,
			&chanmon_cfgs[1].fee_estimator,
			&persister_1,
			&chanmon_cfgs[1].keys_manager,
		);
		node_cfgs[0].chain_monitor = chain_mon_0;
		node_cfgs[1].chain_monitor = chain_mon_1;
		let legacy_cfg = test_legacy_channel_config();
		let node_chanmgrs =
			create_node_chanmgrs(2, &node_cfgs, &[Some(legacy_cfg.clone()), Some(legacy_cfg)]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

		// Check that the persisted channel data is empty before any channels are
		// open.
		let mut persisted_chan_data_0 =
			persister_0.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data_0.len(), 0);
		let mut persisted_chan_data_1 =
			persister_1.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data_1.len(), 0);

		// Helper to make sure the channel is on the expected update ID.
		macro_rules! check_persisted_data {
			($expected_update_id: expr) => {
				persisted_chan_data_0 =
					persister_0.read_all_channel_monitors_with_updates().unwrap();
				// check that we stored only one monitor
				assert_eq!(persisted_chan_data_0.len(), 1);
				for (_, mon) in persisted_chan_data_0.iter() {
					// check that when we read it, we got the right update id
					assert_eq!(mon.get_latest_update_id(), $expected_update_id);

					let monitor_name = mon.persistence_key();
					let expected_updates = if max_pending_updates_0 == 0 {
						0
					} else {
						mon.get_latest_update_id() % max_pending_updates_0
					};
					let update_list = KVStoreSync::list(
						&kv_store_0,
						CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
						&monitor_name.to_string(),
					);
					assert_eq!(update_list.unwrap().len() as u64, expected_updates, "persister 0");
				}
				persisted_chan_data_1 =
					persister_1.read_all_channel_monitors_with_updates().unwrap();
				assert_eq!(persisted_chan_data_1.len(), 1);
				for (_, mon) in persisted_chan_data_1.iter() {
					assert_eq!(mon.get_latest_update_id(), $expected_update_id);
					let monitor_name = mon.persistence_key();
					let expected_updates = if max_pending_updates_1 == 0 {
						0
					} else {
						mon.get_latest_update_id() % max_pending_updates_1
					};
					let update_list = KVStoreSync::list(
						&kv_store_1,
						CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
						&monitor_name.to_string(),
					);
					assert_eq!(update_list.unwrap().len() as u64, expected_updates, "persister 1");
				}
			};
		}

		// Create some initial channel and check that a channel was persisted.
		let _ = create_announced_chan_between_nodes(&nodes, 0, 1);
		check_persisted_data!(0);

		// Send a few payments and make sure the monitors are updated to the latest.
		send_payment(&nodes[0], &vec![&nodes[1]][..], 8_000_000);
		check_persisted_data!(EXPECTED_UPDATES_PER_PAYMENT);
		send_payment(&nodes[1], &vec![&nodes[0]][..], 4_000_000);
		check_persisted_data!(2 * EXPECTED_UPDATES_PER_PAYMENT);

		// Send a few more payments to try all the alignments of max pending updates with
		// updates for a payment sent and received.
		let mut sender = 0;
		for i in 3..=max_pending_updates_0 * 2 {
			let receiver;
			if sender == 0 {
				sender = 1;
				receiver = 0;
			} else {
				sender = 0;
				receiver = 1;
			}
			send_payment(&nodes[sender], &vec![&nodes[receiver]][..], 21_000);
			check_persisted_data!(i * EXPECTED_UPDATES_PER_PAYMENT);
		}

		// Force close because cooperative close doesn't result in any persisted
		// updates.

		let node_id_1 = nodes[1].node.get_our_node_id();
		let chan_id = nodes[0].node.list_channels()[0].channel_id;
		let message = "Channel force-closed".to_owned();
		nodes[0]
			.node
			.force_close_broadcasting_latest_txn(&chan_id, &node_id_1, message.clone())
			.unwrap();

		let reason =
			ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
		check_closed_event(&nodes[0], 1, reason, &[node_id_1], 100000);
		check_closed_broadcast(&nodes[0], 1, true);
		check_added_monitors(&nodes[0], 1);

		let node_txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert_eq!(node_txn.len(), 1);
		let txn = vec![node_txn[0].clone(), node_txn[0].clone()];
		let dummy_block = create_dummy_block(nodes[0].best_block_hash(), 42, txn);
		connect_block(&nodes[1], &dummy_block);

		let reason = ClosureReason::CommitmentTxConfirmed;
		let node_id_0 = nodes[0].node.get_our_node_id();
		check_closed_event(&nodes[1], 1, reason, &[node_id_0], 100000);
		check_closed_broadcast(&nodes[1], 1, true);
		check_added_monitors(&nodes[1], 1);

		// Make sure everything is persisted as expected after close.
		// We always send at least two payments, and loop up to max_pending_updates_0 * 2.
		check_persisted_data!(
			cmp::max(2, max_pending_updates_0 * 2) * EXPECTED_UPDATES_PER_PAYMENT + 1
		);
	}

	#[test]
	fn persister_with_real_monitors() {
		do_persister_with_real_monitors(7, 3);
		do_persister_with_real_monitors(0, 1);
		do_persister_with_real_monitors(4, 2);
	}

	// Test that if the `MonitorUpdatingPersister`'s can't actually write, trying to persist a
	// monitor or update with it results in the persister returning an UnrecoverableError status.
	#[test]
	fn unrecoverable_error_on_write_failure() {
		// Set up a dummy channel and force close. This will produce a monitor
		// that we can then use to test persistence.
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
		let chan = create_announced_chan_between_nodes(&nodes, 0, 1);

		let message = "Channel force-closed".to_owned();
		let node_id_0 = nodes[0].node.get_our_node_id();
		nodes[1]
			.node
			.force_close_broadcasting_latest_txn(&chan.2, &node_id_0, message.clone())
			.unwrap();
		let reason =
			ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
		check_closed_event(&nodes[1], 1, reason, &[node_id_0], 100000);

		{
			let mut added_monitors = nodes[1].chain_monitor.added_monitors.lock().unwrap();
			let cmu_map = nodes[1].chain_monitor.monitor_updates.lock().unwrap();
			let cmu = &cmu_map.get(&added_monitors[0].1.channel_id()).unwrap()[0];

			let store = TestStore::new(true);
			let ro_persister = MonitorUpdatingPersister::new(
				&store,
				node_cfgs[0].logger,
				11,
				node_cfgs[0].keys_manager,
				node_cfgs[0].keys_manager,
				node_cfgs[0].tx_broadcaster,
				node_cfgs[0].fee_estimator,
			);
			let monitor_name = added_monitors[0].1.persistence_key();
			match ro_persister.persist_new_channel(monitor_name, &added_monitors[0].1) {
				ChannelMonitorUpdateStatus::UnrecoverableError => {
					// correct result
				},
				ChannelMonitorUpdateStatus::Completed => {
					panic!("Completed persisting new channel when shouldn't have")
				},
				ChannelMonitorUpdateStatus::InProgress => {
					panic!("Returned InProgress when shouldn't have")
				},
			}
			match ro_persister.update_persisted_channel(
				monitor_name,
				Some(cmu),
				&added_monitors[0].1,
			) {
				ChannelMonitorUpdateStatus::UnrecoverableError => {
					// correct result
				},
				ChannelMonitorUpdateStatus::Completed => {
					panic!("Completed persisting new channel when shouldn't have")
				},
				ChannelMonitorUpdateStatus::InProgress => {
					panic!("Returned InProgress when shouldn't have")
				},
			}
			added_monitors.clear();
		}
		nodes[1].node.get_and_clear_pending_msg_events();
	}

	// Confirm that the `clean_stale_updates` function finds and deletes stale updates.
	#[test]
	fn clean_stale_updates_works() {
		let test_max_pending_updates = 7;
		let chanmon_cfgs = create_chanmon_cfgs(3);
		let kv_store_0 = TestStore::new(false);
		let persister_0 = MonitorUpdatingPersister::new(
			&kv_store_0,
			&chanmon_cfgs[0].logger,
			test_max_pending_updates,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].fee_estimator,
		);
		let kv_store_1 = TestStore::new(false);
		let persister_1 = MonitorUpdatingPersister::new(
			&kv_store_1,
			&chanmon_cfgs[1].logger,
			test_max_pending_updates,
			&chanmon_cfgs[1].keys_manager,
			&chanmon_cfgs[1].keys_manager,
			&chanmon_cfgs[1].tx_broadcaster,
			&chanmon_cfgs[1].fee_estimator,
		);
		let mut node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let chain_mon_0 = test_utils::TestChainMonitor::new(
			Some(&chanmon_cfgs[0].chain_source),
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].logger,
			&chanmon_cfgs[0].fee_estimator,
			&persister_0,
			&chanmon_cfgs[0].keys_manager,
		);
		let chain_mon_1 = test_utils::TestChainMonitor::new(
			Some(&chanmon_cfgs[1].chain_source),
			&chanmon_cfgs[1].tx_broadcaster,
			&chanmon_cfgs[1].logger,
			&chanmon_cfgs[1].fee_estimator,
			&persister_1,
			&chanmon_cfgs[1].keys_manager,
		);
		node_cfgs[0].chain_monitor = chain_mon_0;
		node_cfgs[1].chain_monitor = chain_mon_1;
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

		// Check that the persisted channel data is empty before any channels are
		// open.
		let persisted_chan_data = persister_0.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data.len(), 0);

		// Create some initial channel
		let _ = create_announced_chan_between_nodes(&nodes, 0, 1);

		// Send a few payments to advance the updates a bit
		send_payment(&nodes[0], &vec![&nodes[1]][..], 8_000_000);
		send_payment(&nodes[1], &vec![&nodes[0]][..], 4_000_000);

		// Get the monitor and make a fake stale update at update_id=1 (lowest height of an update possible)
		let persisted_chan_data = persister_0.read_all_channel_monitors_with_updates().unwrap();
		let (_, monitor) = &persisted_chan_data[0];
		let monitor_name = monitor.persistence_key();
		KVStoreSync::write(
			&kv_store_0,
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_name.to_string(),
			UpdateName::from(1).as_str(),
			vec![0u8; 1],
		)
		.unwrap();

		// Do the stale update cleanup
		persister_0.cleanup_stale_updates(false).unwrap();

		// Confirm the stale update is unreadable/gone
		assert!(KVStoreSync::read(
			&kv_store_0,
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_name.to_string(),
			UpdateName::from(1).as_str()
		)
		.is_err());
	}

	// Confirm that archiving a monitor also removes its stored updates. A new monitor may later
	// be persisted under the same key (e.g. a v1 channel whose funder reuses the funding outpoint
	// of the archived one), and reading it must not replay the archived channel's updates onto it.
	#[test]
	fn archive_removes_monitor_updates() {
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let kv_store = TestStore::new(false);
		let persister = MonitorUpdatingPersister::new(
			&kv_store,
			&chanmon_cfgs[0].logger,
			100,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].fee_estimator,
		);
		let mut node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let chain_mon_0 = test_utils::TestChainMonitor::new(
			Some(&chanmon_cfgs[0].chain_source),
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].logger,
			&chanmon_cfgs[0].fee_estimator,
			&persister,
			&chanmon_cfgs[0].keys_manager,
		);
		node_cfgs[0].chain_monitor = chain_mon_0;
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

		let _ = create_announced_chan_between_nodes(&nodes, 0, 1);
		send_payment(&nodes[0], &vec![&nodes[1]][..], 8_000_000);

		let persisted_chan_data = persister.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data.len(), 1);
		let (_, monitor) = &persisted_chan_data[0];
		let monitor_name = monitor.persistence_key();
		let monitor_key = monitor_name.to_string();

		let update_list = KVStoreSync::list(
			&kv_store,
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap();
		assert!(!update_list.is_empty());

		Persist::<TestChannelSigner>::archive_persisted_channel(&persister, monitor_name);

		assert!(KVStoreSync::read(
			&kv_store,
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			&monitor_key,
		)
		.is_ok());
		assert!(KVStoreSync::read(
			&kv_store,
			CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			&monitor_key,
		)
		.is_err());
		let update_list = KVStoreSync::list(
			&kv_store,
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap();
		assert!(update_list.is_empty());
	}

	// Confirm that persisting a new monitor under a key which has an archived monitor is refused,
	// leaving the persistence in progress forever: the fresh monitor would alias the archived
	// one, and archiving the fresh monitor later would overwrite the archived monitor.
	#[test]
	fn refuses_new_monitor_aliasing_archived_monitor() {
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let kv_store = TestStore::new(false);
		let persister = MonitorUpdatingPersister::new(
			&kv_store,
			&chanmon_cfgs[0].logger,
			100,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].fee_estimator,
		);
		let mut node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let chain_mon_0 = test_utils::TestChainMonitor::new(
			Some(&chanmon_cfgs[0].chain_source),
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].logger,
			&chanmon_cfgs[0].fee_estimator,
			&persister,
			&chanmon_cfgs[0].keys_manager,
		);
		node_cfgs[0].chain_monitor = chain_mon_0;
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

		let _ = create_announced_chan_between_nodes(&nodes, 0, 1);
		send_payment(&nodes[0], &vec![&nodes[1]][..], 8_000_000);

		let persisted_chan_data = persister.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data.len(), 1);
		let (_, monitor) = &persisted_chan_data[0];
		let monitor_name = monitor.persistence_key();
		let monitor_key = monitor_name.to_string();

		Persist::<TestChannelSigner>::archive_persisted_channel(&persister, monitor_name);
		let archived_monitor_bytes = KVStoreSync::read(
			&kv_store,
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap();

		let status =
			Persist::<TestChannelSigner>::persist_new_channel(&persister, monitor_name, monitor);
		assert_eq!(status, ChannelMonitorUpdateStatus::InProgress);
		assert!(KVStoreSync::read(
			&kv_store,
			CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			&monitor_key,
		)
		.is_err());
		assert_eq!(
			KVStoreSync::read(
				&kv_store,
				ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
				ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
				&monitor_key,
			)
			.unwrap(),
			archived_monitor_bytes
		);
	}

	// Confirm that persisting a new monitor whose channel ID matches an archived monitor's is
	// refused even though its storage key does not: a v1 channel ID is the funding txid with the
	// output index XORed into its last two bytes, so a peer can open a channel whose funding
	// outpoint maps to an archived channel's ID, and a v2 channel ID is derived from the peers'
	// basepoints. A monitor persisted under such a channel ID would be indistinguishable from the
	// archived channel's on any lookup by channel ID.
	#[test]
	fn refuses_new_monitor_reusing_archived_channel_id() {
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let kv_store = TestStore::new(false);
		let persister = MonitorUpdatingPersister::new(
			&kv_store,
			&chanmon_cfgs[0].logger,
			100,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].fee_estimator,
		);
		let mut node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let chain_mon_0 = test_utils::TestChainMonitor::new(
			Some(&chanmon_cfgs[0].chain_source),
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].logger,
			&chanmon_cfgs[0].fee_estimator,
			&persister,
			&chanmon_cfgs[0].keys_manager,
		);
		node_cfgs[0].chain_monitor = chain_mon_0;
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

		let _ = create_announced_chan_between_nodes(&nodes, 0, 1);
		send_payment(&nodes[0], &vec![&nodes[1]][..], 8_000_000);

		let persisted_chan_data = persister.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data.len(), 1);
		let (_, monitor) = &persisted_chan_data[0];
		let monitor_name = monitor.persistence_key();
		let channel_id = monitor.channel_id();
		let MonitorName::V1Channel(funding_outpoint) = monitor_name else {
			panic!("Expected a v1 channel monitor");
		};
		let monitor_key = monitor_name.to_string();

		Persist::<TestChannelSigner>::archive_persisted_channel(&persister, monitor_name);
		let archived_monitor_bytes = KVStoreSync::read(
			&kv_store,
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap();

		// Flipping the same bit in both the funding txid and the output index yields a distinct
		// outpoint with the same v1 channel ID, as the output index is XORed into the txid's last
		// two bytes when the channel ID is derived.
		let mut alias_txid = funding_outpoint.txid.to_byte_array();
		alias_txid[31] ^= 1;
		let alias_outpoint =
			OutPoint { txid: Txid::from_byte_array(alias_txid), index: funding_outpoint.index ^ 1 };
		assert_ne!(alias_outpoint, funding_outpoint);
		assert_eq!(ChannelId::v1_from_funding_outpoint(alias_outpoint), channel_id);
		let alias_key = MonitorName::V1Channel(alias_outpoint).to_string();

		let status = Persist::<TestChannelSigner>::persist_new_channel(
			&persister,
			MonitorName::V1Channel(alias_outpoint),
			monitor,
		);
		assert_eq!(status, ChannelMonitorUpdateStatus::InProgress);
		assert!(KVStoreSync::read(
			&kv_store,
			CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			&alias_key,
		)
		.is_err());
		assert_eq!(
			KVStoreSync::read(
				&kv_store,
				ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
				ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
				&monitor_key,
			)
			.unwrap(),
			archived_monitor_bytes
		);

		// A fresh v2 monitor whose channel ID matches the archived v1 monitor's is equally
		// refused, so a channel ID cannot be reused across channel versions either.
		let status = Persist::<TestChannelSigner>::persist_new_channel(
			&persister,
			MonitorName::V2Channel(channel_id),
			monitor,
		);
		assert_eq!(status, ChannelMonitorUpdateStatus::InProgress);
		assert!(KVStoreSync::read(
			&kv_store,
			CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			&channel_id.to_string(),
		)
		.is_err());
	}

	// Confirm that the default `Persist` implementation over a `KVStoreSync` also refuses to
	// persist a new monitor under a key which has an archived monitor.
	#[test]
	fn default_persister_refuses_new_monitor_aliasing_archived_monitor() {
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let kv_store = TestStore::new(false);
		let persister = MonitorUpdatingPersister::new(
			&kv_store,
			&chanmon_cfgs[0].logger,
			100,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].fee_estimator,
		);
		let mut node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let chain_mon_0 = test_utils::TestChainMonitor::new(
			Some(&chanmon_cfgs[0].chain_source),
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].logger,
			&chanmon_cfgs[0].fee_estimator,
			&persister,
			&chanmon_cfgs[0].keys_manager,
		);
		node_cfgs[0].chain_monitor = chain_mon_0;
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

		let _ = create_announced_chan_between_nodes(&nodes, 0, 1);
		send_payment(&nodes[0], &vec![&nodes[1]][..], 8_000_000);

		let persisted_chan_data = persister.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data.len(), 1);
		let (_, monitor) = &persisted_chan_data[0];
		let monitor_name = monitor.persistence_key();
		let monitor_key = monitor_name.to_string();

		// The blanket `Persist` implementation is exercised on a separate store, as the monitor
		// was persisted to `kv_store` above.
		let blanket_impl_store = TestStore::new(false);
		KVStoreSync::write(
			&blanket_impl_store,
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			&monitor_key,
			monitor.encode(),
		)
		.unwrap();

		let status = Persist::<TestChannelSigner>::persist_new_channel(
			&blanket_impl_store,
			monitor_name,
			monitor,
		);
		assert_eq!(status, ChannelMonitorUpdateStatus::InProgress);
		assert!(KVStoreSync::read(
			&blanket_impl_store,
			CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			&monitor_key,
		)
		.is_err());
	}

	// Confirm that reading all monitors removes updates left behind for already-archived monitors
	// by a prior version, as a new monitor may later be persisted under the same key and must not
	// have the archived channel's updates replayed onto it.
	#[test]
	fn read_all_removes_archived_monitors_updates() {
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let kv_store = TestStore::new(false);
		let persister = MonitorUpdatingPersister::new(
			&kv_store,
			&chanmon_cfgs[0].logger,
			100,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].fee_estimator,
		);
		let mut node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let chain_mon_0 = test_utils::TestChainMonitor::new(
			Some(&chanmon_cfgs[0].chain_source),
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].logger,
			&chanmon_cfgs[0].fee_estimator,
			&persister,
			&chanmon_cfgs[0].keys_manager,
		);
		node_cfgs[0].chain_monitor = chain_mon_0;
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

		let _ = create_announced_chan_between_nodes(&nodes, 0, 1);
		send_payment(&nodes[0], &vec![&nodes[1]][..], 8_000_000);

		let persisted_chan_data = persister.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data.len(), 1);
		let (_, monitor) = &persisted_chan_data[0];
		let monitor_name = monitor.persistence_key();
		let monitor_key = monitor_name.to_string();

		// Simulate a store written by a prior version, which archived the monitor without removing
		// its updates.
		let monitor_bytes = KVStoreSync::read(
			&kv_store,
			CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap();
		KVStoreSync::write(
			&kv_store,
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			&monitor_key,
			monitor_bytes,
		)
		.unwrap();
		KVStoreSync::remove(
			&kv_store,
			CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			&monitor_key,
			false,
		)
		.unwrap();
		assert!(!KVStoreSync::list(
			&kv_store,
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap()
		.is_empty());

		let persisted_chan_data = persister.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data.len(), 0);
		assert!(KVStoreSync::list(
			&kv_store,
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap()
		.is_empty());
	}

	// Confirm that reading all monitors does not remove the updates stored under a key which also
	// has a live monitor: a live monitor can share its key with an archived entry (e.g. when a
	// crash left the archived copy behind before the live monitor was removed) and its stored
	// updates may still be needed.
	#[test]
	fn read_all_keeps_live_monitors_updates() {
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let kv_store = TestStore::new(false);
		let persister = MonitorUpdatingPersister::new(
			&kv_store,
			&chanmon_cfgs[0].logger,
			100,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].fee_estimator,
		);
		let mut node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let chain_mon_0 = test_utils::TestChainMonitor::new(
			Some(&chanmon_cfgs[0].chain_source),
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].logger,
			&chanmon_cfgs[0].fee_estimator,
			&persister,
			&chanmon_cfgs[0].keys_manager,
		);
		node_cfgs[0].chain_monitor = chain_mon_0;
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

		let _ = create_announced_chan_between_nodes(&nodes, 0, 1);
		send_payment(&nodes[0], &vec![&nodes[1]][..], 8_000_000);

		let persisted_chan_data = persister.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data.len(), 1);
		let (_, monitor) = &persisted_chan_data[0];
		let monitor_key = monitor.persistence_key().to_string();

		// Simulate a crash mid-way through archiving, which left the archived copy in place
		// without removing the live monitor or its updates.
		let monitor_bytes = KVStoreSync::read(
			&kv_store,
			CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap();
		KVStoreSync::write(
			&kv_store,
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_PRIMARY_NAMESPACE,
			ARCHIVED_CHANNEL_MONITOR_PERSISTENCE_SECONDARY_NAMESPACE,
			&monitor_key,
			monitor_bytes,
		)
		.unwrap();
		assert!(!KVStoreSync::list(
			&kv_store,
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap()
		.is_empty());

		let persisted_chan_data = persister.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data.len(), 1);
		assert!(!KVStoreSync::list(
			&kv_store,
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap()
		.is_empty());
	}
	// Confirm we still handle the `u64::MAX` `update_id` that pre-0.1 LDK used for post-close
	// `ChannelMonitorUpdate`s, both when reading a leftover update from disk and when one is handed
	// to the persister to write.
	#[test]
	fn legacy_closed_channel_update() {
		let max_pending_updates = 7;
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let kv_store = TestStore::new(false);
		let persister = MonitorUpdatingPersister::new(
			&kv_store,
			&chanmon_cfgs[0].logger,
			max_pending_updates,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].fee_estimator,
		);
		let mut node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let chain_mon_0 = test_utils::TestChainMonitor::new(
			Some(&chanmon_cfgs[0].chain_source),
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].logger,
			&chanmon_cfgs[0].fee_estimator,
			&persister,
			&chanmon_cfgs[0].keys_manager,
		);
		node_cfgs[0].chain_monitor = chain_mon_0;
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

		let _ = create_announced_chan_between_nodes(&nodes, 0, 1);
		send_payment(&nodes[0], &vec![&nodes[1]][..], 8_000_000);
		send_payment(&nodes[1], &vec![&nodes[0]][..], 4_000_000);

		let persisted_chan_data = persister.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data.len(), 1);
		let (_, monitor) = &persisted_chan_data[0];
		let monitor_name = monitor.persistence_key();
		let monitor_key = monitor_name.to_string();
		assert_ne!(monitor.get_latest_update_id(), u64::MAX);

		let legacy_update = ChannelMonitorUpdate {
			update_id: u64::MAX,
			updates: vec![ChannelMonitorUpdateStep::ChannelForceClosed {
				should_broadcast: true,
				counterparty_failed_htlcs: Vec::new(),
			}],
			channel_id: Some(monitor.channel_id()),
		};

		// Store the update as a standalone file, as a pre-0.1 persister would have, and check that
		// reading the monitor back replays it.
		KVStoreSync::write(
			&kv_store,
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_key,
			UpdateName::from(u64::MAX).as_str(),
			legacy_update.encode(),
		)
		.unwrap();

		let persisted_chan_data = persister.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data.len(), 1);
		let (_, closed_monitor) = &persisted_chan_data[0];
		assert_eq!(closed_monitor.get_latest_update_id(), u64::MAX);

		let update_list = KVStoreSync::list(
			&kv_store,
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap();
		assert!(!update_list.is_empty());

		// Writing a sentinel-id update should do a full monitor write rather than a standalone
		// update file, and purge all stale update files.
		let status =
			persister.update_persisted_channel(monitor_name, Some(&legacy_update), closed_monitor);
		assert_eq!(status, ChannelMonitorUpdateStatus::Completed);

		let update_list = KVStoreSync::list(
			&kv_store,
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap();
		assert!(update_list.is_empty());

		let persisted_chan_data = persister.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data.len(), 1);
		assert_eq!(persisted_chan_data[0].1.get_latest_update_id(), u64::MAX);
	}

	// Confirm that updates stored after a gap in the update sequence are archived on restore and
	// not applied out of order, per the `Persist` contract.
	#[test]
	fn archives_monitor_updates_after_gap_on_restore() {
		let max_pending_updates = 7;
		let chanmon_cfgs = create_chanmon_cfgs(2);
		let kv_store = TestStore::new(false);
		let persister = MonitorUpdatingPersister::new(
			&kv_store,
			&chanmon_cfgs[0].logger,
			max_pending_updates,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].keys_manager,
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].fee_estimator,
		);
		let mut node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		let chain_mon_0 = test_utils::TestChainMonitor::new(
			Some(&chanmon_cfgs[0].chain_source),
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].logger,
			&chanmon_cfgs[0].fee_estimator,
			&persister,
			&chanmon_cfgs[0].keys_manager,
		);
		node_cfgs[0].chain_monitor = chain_mon_0;
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

		let _ = create_announced_chan_between_nodes(&nodes, 0, 1);
		send_payment(&nodes[0], &vec![&nodes[1]][..], 8_000_000);
		send_payment(&nodes[1], &vec![&nodes[0]][..], 4_000_000);

		// Two payments leave a full monitor snapshot consolidated at `max_pending_updates` and
		// the updates since then stored standalone, which restore replays on top of the
		// snapshot.
		let persisted_chan_data = persister.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data.len(), 1);
		let (_, monitor) = &persisted_chan_data[0];
		let monitor_key = monitor.persistence_key().to_string();
		assert_eq!(monitor.get_latest_update_id(), 2 * EXPECTED_UPDATES_PER_PAYMENT);
		let mut update_list = KVStoreSync::list(
			&kv_store,
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap();
		update_list.sort_by_key(|name| name.parse::<u64>().unwrap());
		let expected_updates: Vec<String> = (max_pending_updates + 1
			..=2 * EXPECTED_UPDATES_PER_PAYMENT)
			.map(|id| UpdateName::from(id).as_str().to_string())
			.collect();
		assert_eq!(update_list, expected_updates);

		// Simulate a crash where an update was durably stored while the update preceding it was
		// lost, leaving a gap in the stored updates.
		KVStoreSync::remove(
			&kv_store,
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_key,
			UpdateName::from(max_pending_updates + 1).as_str(),
			false,
		)
		.unwrap();

		// Restoring the monitor must archive the updates after the gap, rather than applying
		// them out of order or leaving them in place to be replayed once the gap is filled.
		let persisted_chan_data = persister.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(persisted_chan_data.len(), 1);
		assert_eq!(persisted_chan_data[0].1.get_latest_update_id(), max_pending_updates);

		let update_list = KVStoreSync::list(
			&kv_store,
			CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap();
		assert!(update_list.is_empty());
		let mut archived_list = KVStoreSync::list(
			&kv_store,
			ARCHIVED_CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
			&monitor_key,
		)
		.unwrap();
		archived_list.sort_by_key(|name| name.parse::<u64>().unwrap());
		let expected_archived: Vec<String> = (max_pending_updates + 2
			..=2 * EXPECTED_UPDATES_PER_PAYMENT)
			.map(|id| UpdateName::from(id).as_str().to_string())
			.collect();
		assert_eq!(archived_list, expected_archived);
	}

	fn persist_fn<P: Deref, ChannelSigner: EcdsaChannelSigner>(_persist: P) -> bool
	where
		P::Target: Persist<ChannelSigner>,
	{
		true
	}

	#[test]
	fn kvstore_trait_object_usage() {
		let store: Arc<dyn KVStoreSync + Send + Sync> = Arc::new(TestStore::new(false));
		assert!(persist_fn::<_, TestChannelSigner>(Arc::clone(&store)));
	}
}
