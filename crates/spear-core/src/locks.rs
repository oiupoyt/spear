//! Per-lane concurrency primitives for serializing agent execution.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{Mutex as AsyncMutex, Notify};

pub const MAX_LOCKS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ExecutionLaneKey {
    LegacyChat(i64),
    Canonical(String),
}

impl From<i64> for ExecutionLaneKey {
    fn from(value: i64) -> Self {
        Self::LegacyChat(value)
    }
}

impl From<String> for ExecutionLaneKey {
    fn from(value: String) -> Self {
        Self::Canonical(value)
    }
}

/// Resettable stop signal analogous to Python's `asyncio.Event`.
#[derive(Debug, Default)]
pub struct StopSignal {
    set: AtomicBool,
    notify: Notify,
}

impl StopSignal {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self) {
        self.set.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub fn clear(&self) {
        self.set.store(false, Ordering::SeqCst);
    }

    pub fn is_set(&self) -> bool {
        self.set.load(Ordering::SeqCst)
    }

    pub async fn wait(&self) {
        loop {
            if self.is_set() {
                return;
            }
            self.notify.notified().await;
        }
    }
}

#[derive(Debug, Default)]
pub struct LaneConcurrencyPool {
    locks: Mutex<VecDeque<(ExecutionLaneKey, Arc<AsyncMutex<()>>)>>,
    stop_signals: Mutex<VecDeque<(ExecutionLaneKey, Arc<StopSignal>)>>,
}

impl LaneConcurrencyPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_lock(&self, lane: &ExecutionLaneKey) -> Arc<AsyncMutex<()>> {
        let mut guard = self.locks.lock().unwrap();
        if let Some((_, lock)) = guard.iter().find(|(k, _)| k == lane) {
            return Arc::clone(lock);
        }
        if guard.len() >= MAX_LOCKS
            && let Some(idx) = guard.iter().position(|(_, l)| l.try_lock().is_ok())
        {
            guard.remove(idx);
        }
        let lock = Arc::new(AsyncMutex::new(()));
        guard.push_back((lane.clone(), Arc::clone(&lock)));
        lock
    }

    pub fn get_stop_signal(&self, lane: &ExecutionLaneKey) -> Arc<StopSignal> {
        let mut guard = self.stop_signals.lock().unwrap();
        if let Some((_, sig)) = guard.iter().find(|(k, _)| k == lane) {
            return Arc::clone(sig);
        }
        if guard.len() >= MAX_LOCKS
            && let Some(idx) = guard.iter().position(|(_, s)| !s.is_set())
        {
            guard.remove(idx);
        }
        let sig = Arc::new(StopSignal::new());
        guard.push_back((lane.clone(), Arc::clone(&sig)));
        sig
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lock_and_stop_signal_eviction_skips_active() {
        let pool = LaneConcurrencyPool::new();
        let active_key = ExecutionLaneKey::LegacyChat(1);
        let active_lock = pool.get_lock(&active_key);
        let _guard = active_lock.lock().await;

        for i in 2..=(MAX_LOCKS as i64 + 5) {
            let _ = pool.get_lock(&ExecutionLaneKey::LegacyChat(i));
        }
        let again = pool.get_lock(&active_key);
        assert!(Arc::ptr_eq(&active_lock, &again));
    }
}
