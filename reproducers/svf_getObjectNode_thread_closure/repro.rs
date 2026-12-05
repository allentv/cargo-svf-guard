//! Minimal standalone reproducer (pre-fix `cargo-svf-guard` rename pass).
//! Reproduces: `saber: LLVMModule.cpp:1098: LLVMModuleSet::getObjectNode:
//! Assertion "iter!=objSymMap.end() && obj sym not found" failed`.
extern "C" {
    fn malloc(n: usize) -> *mut u8;
    fn free(p: *mut u8);
}

pub struct Buf {
    ptr: *mut u8,
    size: usize,
}

impl Buf {
    pub fn new(size: usize) -> Self {
        let ptr = unsafe { malloc(size) };
        unsafe { std::ptr::write_bytes(ptr, 0, size) };
        Self { ptr, size }
    }

    pub fn write(&mut self, index: usize, value: u8) {
        unsafe { *self.ptr.add(index) = value; }
    }

    pub fn read(&self, index: usize) -> u8 {
        unsafe { *self.ptr.add(index) }
    }
}

impl Clone for Buf {
    fn clone(&self) -> Self {
        Self { ptr: self.ptr, size: self.size }
    }
}

impl Drop for Buf {
    fn drop(&mut self) {
        unsafe { free(self.ptr) };
    }
}

unsafe impl Send for Buf {}
unsafe impl Sync for Buf {}

pub fn racing_drops() {
    let original = Buf::new(64);
    let copy = original.clone();
    let first = std::thread::spawn(move || {
        let mut buf = original;
        buf.write(0, 0x11);
    });
    let second = std::thread::spawn(move || {
        let mut buf = copy;
        buf.write(1, 0x22);
    });
    first.join().unwrap();
    second.join().unwrap();
}
