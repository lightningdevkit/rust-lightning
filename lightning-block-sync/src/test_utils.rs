use crate::poll::{Validate, ValidatedBlockHeader};
use crate::{
	BlockData, BlockHeaderData, BlockSource, BlockSourceError, BlockSourceResult, HeaderCache,
};

use bitcoin::block::{Block, Header, Version};
use bitcoin::constants::genesis_block;
use bitcoin::hash_types::{BlockHash, TxMerkleNode};
use bitcoin::locktime::absolute::LockTime;
use bitcoin::network::Network;
use bitcoin::transaction::{self, TxIn};
use bitcoin::{OutPoint, ScriptBuf, Sequence, Transaction, Witness};

use lightning::chain;
use lightning::chain::BlockLocator;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::Future;

#[derive(Default)]
pub struct Blockchain {
	pub blocks: Vec<Block>,
	without_blocks: Option<std::ops::RangeFrom<usize>>,
	without_headers: bool,
	malformed_headers: bool,
	filtered_blocks: bool,
}

impl Blockchain {
	pub fn default() -> Self {
		Blockchain::with_network(Network::Bitcoin)
	}

	pub fn with_network(network: Network) -> Self {
		let blocks = vec![genesis_block(network)];
		Self { blocks, ..Default::default() }
	}

	pub fn with_height(mut self, height: usize) -> Self {
		self.blocks.reserve_exact(height);
		let bits = bitcoin::Target::from_be_bytes([0xff; 32]).to_compact_lossy();
		for i in 1..=height {
			let prev_block = &self.blocks[i - 1];
			let prev_blockhash = prev_block.block_hash();
			let time = prev_block.header.time + height as u32;
			// Must have at least one transaction, because the merkle root is not defined for an empty block
			// and we would fail when we later checked, as of bitcoin crate 0.28.0.
			// Note that elsewhere in tests we assume that the merkle root of an empty block is all zeros,
			// but that's OK because those tests don't trigger the check.
			// The coinbase must look like an actual coinbase (i.e., have a single null-prevout input),
			// otherwise blocks without witness data fail BlockData validation's witness commitment check.
			let coinbase = Transaction {
				version: transaction::Version(0),
				lock_time: LockTime::ZERO,
				input: vec![TxIn {
					previous_output: OutPoint::null(),
					script_sig: ScriptBuf::new(),
					sequence: Sequence::MAX,
					witness: Witness::new(),
				}],
				output: vec![],
			};
			let merkle_root = TxMerkleNode::from_raw_hash(coinbase.compute_txid().to_raw_hash());
			self.blocks.push(Block {
				header: Header {
					version: Version::NO_SOFT_FORK_SIGNALLING,
					prev_blockhash,
					merkle_root,
					time,
					bits,
					nonce: 0,
				},
				txdata: vec![coinbase],
			});
		}
		self
	}

	pub fn without_blocks(self, range: std::ops::RangeFrom<usize>) -> Self {
		Self { without_blocks: Some(range), ..self }
	}

	pub fn without_headers(self) -> Self {
		Self { without_headers: true, ..self }
	}

	pub fn malformed_headers(self) -> Self {
		Self { malformed_headers: true, ..self }
	}

	pub fn filtered_blocks(self) -> Self {
		Self { filtered_blocks: true, ..self }
	}

	pub fn fork_at_height(&self, height: usize) -> Self {
		assert!(height + 1 < self.blocks.len());
		let mut blocks = self.blocks.clone();
		let mut prev_blockhash = blocks[height].block_hash();
		for block in blocks.iter_mut().skip(height + 1) {
			block.header.prev_blockhash = prev_blockhash;
			block.header.nonce += 1;
			prev_blockhash = block.block_hash();
		}
		Self { blocks, without_blocks: None, ..*self }
	}

	pub fn at_height(&self, height: usize) -> ValidatedBlockHeader {
		let block_header = self.at_height_unvalidated(height);
		let block_hash = self.blocks[height].block_hash();
		block_header.validate(block_hash).unwrap()
	}

	pub fn block_locator_at_height(&self, height: usize) -> BlockLocator {
		let mut previous_blocks = [None; 12];
		for (i, height) in (0..height).rev().take(12).enumerate() {
			previous_blocks[i] = Some(self.blocks[height].block_hash());
		}
		BlockLocator {
			height: height as u32,
			block_hash: self.blocks[height].block_hash(),
			previous_blocks,
		}
	}

	fn at_height_unvalidated(&self, height: usize) -> BlockHeaderData {
		assert!(!self.blocks.is_empty());
		assert!(height < self.blocks.len());
		let mut total_work = self.blocks[0].header.work();
		for i in 1..=height {
			total_work = total_work + self.blocks[i].header.work();
		}
		BlockHeaderData {
			chainwork: total_work,
			height: height as u32,
			header: self.blocks[height].header,
		}
	}

	pub fn tip(&self) -> ValidatedBlockHeader {
		assert!(!self.blocks.is_empty());
		self.at_height(self.blocks.len() - 1)
	}

	pub fn best_block(&self) -> BlockLocator {
		assert!(!self.blocks.is_empty());
		self.block_locator_at_height(self.blocks.len() - 1)
	}

	pub fn disconnect_tip(&mut self) -> Option<Block> {
		self.blocks.pop()
	}

	pub fn header_cache(&self, heights: std::ops::RangeInclusive<usize>) -> HeaderCache {
		let mut cache = HeaderCache::new();
		for i in heights {
			let value = self.at_height(i);
			let key = value.header.block_hash();
			cache.block_connected(key, value);
		}
		cache
	}
}

impl BlockSource for Blockchain {
	fn get_header<'a>(
		&'a self, header_hash: &'a BlockHash, _height_hint: Option<u32>,
	) -> impl Future<Output = BlockSourceResult<BlockHeaderData>> + Send + 'a {
		async move {
			if self.without_headers {
				return Err(BlockSourceError::persistent("header not found"));
			}

			for (height, block) in self.blocks.iter().enumerate() {
				if block.header.block_hash() == *header_hash {
					let mut header_data = self.at_height_unvalidated(height);
					if self.malformed_headers {
						header_data.header.time += 1;
					}

					return Ok(header_data);
				}
			}
			Err(BlockSourceError::transient("header not found"))
		}
	}

	fn get_block<'a>(
		&'a self, header_hash: &'a BlockHash,
	) -> impl Future<Output = BlockSourceResult<BlockData>> + Send + 'a {
		async move {
			for (height, block) in self.blocks.iter().enumerate() {
				if block.header.block_hash() == *header_hash {
					if let Some(without_blocks) = &self.without_blocks {
						if without_blocks.contains(&height) {
							return Err(BlockSourceError::persistent("block not found"));
						}
					}

					if self.filtered_blocks {
						return Ok(BlockData::HeaderOnly(block.header));
					} else {
						return Ok(BlockData::FullBlock(block.clone()));
					}
				}
			}
			Err(BlockSourceError::transient("block not found"))
		}
	}

	fn get_best_block<'a>(
		&'a self,
	) -> impl Future<Output = BlockSourceResult<(BlockHash, Option<u32>)>> + Send + 'a {
		async move {
			match self.blocks.last() {
				None => Err(BlockSourceError::transient("empty chain")),
				Some(block) => {
					let height = (self.blocks.len() - 1) as u32;
					Ok((block.block_hash(), Some(height)))
				},
			}
		}
	}
}

pub struct NullChainListener;

impl chain::Listen for NullChainListener {
	fn filtered_block_connected(
		&self, _header: &Header, _txdata: &chain::transaction::TransactionData, _height: u32,
	) {
	}
	fn blocks_disconnected(&self, _fork_point: BlockLocator) {}
}

pub struct MockChainListener {
	expected_blocks_connected: RefCell<VecDeque<BlockHeaderData>>,
	expected_filtered_blocks_connected: RefCell<VecDeque<BlockHeaderData>>,
	expected_blocks_disconnected: RefCell<VecDeque<BlockHeaderData>>,
}

impl MockChainListener {
	pub fn new() -> Self {
		Self {
			expected_blocks_connected: RefCell::new(VecDeque::new()),
			expected_filtered_blocks_connected: RefCell::new(VecDeque::new()),
			expected_blocks_disconnected: RefCell::new(VecDeque::new()),
		}
	}

	pub fn expect_block_connected(self, block: BlockHeaderData) -> Self {
		self.expected_blocks_connected.borrow_mut().push_back(block);
		self
	}

	pub fn expect_filtered_block_connected(self, block: BlockHeaderData) -> Self {
		self.expected_filtered_blocks_connected.borrow_mut().push_back(block);
		self
	}

	pub fn expect_blocks_disconnected(self, fork_point: BlockHeaderData) -> Self {
		self.expected_blocks_disconnected.borrow_mut().push_back(fork_point);
		self
	}
}

impl chain::Listen for MockChainListener {
	fn block_connected(&self, block: &Block, height: u32) {
		match self.expected_blocks_connected.borrow_mut().pop_front() {
			None => {
				panic!("Unexpected block connected: {:?}", block.block_hash());
			},
			Some(expected_block) => {
				assert_eq!(block.block_hash(), expected_block.header.block_hash());
				assert_eq!(height, expected_block.height);
			},
		}
	}

	fn filtered_block_connected(
		&self, header: &Header, _txdata: &chain::transaction::TransactionData, height: u32,
	) {
		match self.expected_filtered_blocks_connected.borrow_mut().pop_front() {
			None => {
				panic!("Unexpected filtered block connected: {:?}", header.block_hash());
			},
			Some(expected_block) => {
				assert_eq!(header.block_hash(), expected_block.header.block_hash());
				assert_eq!(height, expected_block.height);
			},
		}
	}

	fn blocks_disconnected(&self, fork_point: BlockLocator) {
		match self.expected_blocks_disconnected.borrow_mut().pop_front() {
			None => {
				panic!(
					"Unexpected block(s) disconnected {} at height {}",
					fork_point.block_hash, fork_point.height,
				);
			},
			Some(expected) => {
				assert_eq!(fork_point.block_hash, expected.header.block_hash());
				assert_eq!(fork_point.height, expected.height);
			},
		}
	}
}

impl Drop for MockChainListener {
	fn drop(&mut self) {
		if std::thread::panicking() {
			return;
		}

		let expected_blocks_connected = self.expected_blocks_connected.borrow();
		if !expected_blocks_connected.is_empty() {
			panic!("Expected blocks connected: {:?}", expected_blocks_connected);
		}

		let expected_filtered_blocks_connected = self.expected_filtered_blocks_connected.borrow();
		if !expected_filtered_blocks_connected.is_empty() {
			panic!("Expected filtered_blocks connected: {:?}", expected_filtered_blocks_connected);
		}

		let expected_blocks_disconnected = self.expected_blocks_disconnected.borrow();
		if !expected_blocks_disconnected.is_empty() {
			panic!("Expected blocks disconnected: {:?}", expected_blocks_disconnected);
		}
	}
}
