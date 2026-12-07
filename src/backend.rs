//! Native keyed BLAKE2b-512 for the nonempty Bonsai transcripts.
use blake2::{
    digest::core_api::{Buffer, UpdateCore, VariableOutputCore},
    Blake2bVarCore,
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(crate) struct KeyedBlake2b {
    core: Blake2bVarCore,
    buffer: Buffer<Blake2bVarCore>,
}

impl KeyedBlake2b {
    /// A nonempty prefix makes the key block nonfinal. Compress it directly so
    /// the lazy message buffer and its clones never contain reversible key bytes.
    /// The resulting chaining state is still secret.
    pub(crate) fn new(key: &[u8], prefix: &[u8]) -> Self {
        assert!(matches!(key.len(), 20 | 40));
        assert!(!prefix.is_empty());
        let mut core = Blake2bVarCore::new_with_params(&[], &[], key.len(), 64);
        let mut block = Zeroizing::new([0u8; 128]);
        block[..key.len()].copy_from_slice(key);
        core.update_blocks(core::slice::from_ref((&*block).into()));
        drop(block);
        let mut mac = Self {
            core,
            buffer: Buffer::<Blake2bVarCore>::default(),
        };
        mac.update(prefix);
        mac
    }

    pub(crate) fn update(&mut self, input: &[u8]) {
        self.buffer
            .digest_blocks(input, |blocks| self.core.update_blocks(blocks));
    }

    pub(crate) fn finalize(mut self) -> [u8; 64] {
        let mut tag = [0; 64];
        self.core
            .finalize_variable_core(&mut self.buffer, (&mut tag).into());
        tag
    }
}

#[cfg(test)]
mod tests {
    use super::{Blake2bVarCore, Buffer, KeyedBlake2b};
    use std::format;

    #[test]
    fn short_prefix_does_not_retain_key_bytes_past_the_cursor() {
        // get_data() hides unused bytes, but Clone copies the entire block.
        // The pinned buffer's Debug exposes that block. Use synthetic keys only
        // and check that the comparison actually detects a stale key tail.
        let mut padded = [0u8; 128];
        padded[..40].fill(0xa7);
        let prefix = [0x42; 19];
        let clean = Buffer::<Blake2bVarCore>::new(&prefix);
        let mut stale = Buffer::<Blake2bVarCore>::new(&padded);
        stale.digest_blocks(&prefix, |_| {});
        assert_eq!(stale.get_data(), clean.get_data());
        assert_ne!(format!("{stale:?}"), format!("{clean:?}"));

        for len in [20, 40] {
            let mac = KeyedBlake2b::new(&padded[..len], &prefix);
            assert_eq!(format!("{:?}", mac.clone().buffer), format!("{clean:?}"));
        }
    }

    #[test]
    fn cloned_buffers_contain_only_the_message_suffix() {
        for len in [20, 40] {
            let mac = KeyedBlake2b::new(&[0xa7; 40][..len], &[0x42; 20]);
            for (length, buffered) in [(20, 20), (128, 128), (129, 1)] {
                let mut attempt = mac.clone();
                attempt.update(&[0x42; 129][20..length]);
                for state in [attempt.clone(), attempt] {
                    assert_eq!(state.buffer.get_data(), &[0x42; 128][..buffered]);
                }
            }
        }
    }
}
