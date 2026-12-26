//! The processor time of one thread, for limits on work that must not depend
//! on what else the machine does. Shared by the integration tests and the
//! unit tests of the library.

use std::time::Duration;

/// CPU time the calling thread has used, in user and kernel mode, if the
/// system reports it. Windows counts it in clock ticks of about 16 ms.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn thread_cpu_time() -> Option<Duration> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::Threading::{GetCurrentThread, GetThreadTimes},
    };
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: the call has no conditions. It returns a pseudo handle that is
    // always valid for the calling thread and is not closed.
    let thread = unsafe { GetCurrentThread() };
    // SAFETY: the handle is the calling thread's, and the four pointers are
    // to live local values the call only writes.
    let read = unsafe { GetThreadTimes(thread, &mut created, &mut exited, &mut kernel, &mut user) };
    // In units of 100 ns.
    let units =
        |time: FILETIME| (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    (read != 0).then(|| Duration::from_nanos((units(kernel) + units(user)).saturating_mul(100)))
}

/// CPU time the calling thread has used, if the system reports it.
#[cfg(not(windows))]
pub fn thread_cpu_time() -> Option<Duration> {
    // Linux: the first number is the time on a CPU in nanoseconds, and is
    // zero for a running thread only when the kernel does not count it.
    let text = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    let nanos = text.split_whitespace().next()?.parse().ok()?;
    (nanos > 0).then(|| Duration::from_nanos(nanos))
}

/// CPU time the calling thread has used since it read `before`.
pub fn cpu_since(before: Option<Duration>) -> Option<Duration> {
    thread_cpu_time()?.checked_sub(before?)
}
