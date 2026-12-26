//! POSIX process spawning.
//!
//! The public `posix_spawnattr_t` and `posix_spawn_file_actions_t` objects are
//! opaque to callers.  Their implementation state is kept out-of-line and is
//! keyed by the address of the caller's object.  This avoids depending on the
//! private, libc-specific layouts of either type (glibc, musl, and uClibc do
//! not use identical layouts).
//!
//! The Linux implementation uses rustix's raw runtime syscalls. In
//! particular, `fork`, `execve`, signal operations, and `_exit` do not call
//! back into the libc implementation being provided by this crate. Linux's
//! current descriptor ABI has no FD_CLOFORK flag; that POSIX.1-2024 descriptor
//! inheritance facility therefore cannot be implemented by this Linux module.

use alloc::{ffi::CString, vec::Vec};
use core::{
    cell::UnsafeCell,
    ffi::{c_char, c_int, c_short, c_void, CStr},
    sync::atomic::{AtomicBool, Ordering},
};
use rustix::fd::AsRawFd as _;

use syscalls::{syscall3, Sysno};

use libc::{pid_t, sigset_t};

const POSIX_SPAWN_RESETIDS: c_short = 0x01;
const POSIX_SPAWN_SETPGROUP: c_short = 0x02;
const POSIX_SPAWN_SETSIGDEF: c_short = 0x04;
const POSIX_SPAWN_SETSIGMASK: c_short = 0x08;
const POSIX_SPAWN_SETSCHEDPARAM: c_short = 0x10;
const POSIX_SPAWN_SETSCHEDULER: c_short = 0x20;

// Linux spawn extensions. GNU libc and musl use the same flag values;
// uClibc exposes USEVFORK under its GNU feature set but does not define SETSID.
#[cfg(any(
    target_env = "gnu",
    target_env = "musl",
    target_env = "uclibc",
    target_env = "",
))]
const POSIX_SPAWN_USEVFORK: c_short = 0x40;
// POSIX.1-2024 standardized POSIX_SPAWN_SETSID (Austin Group DR 1044).
// It is supported on Linux independently of the target libc ABI.
const POSIX_SPAWN_SETSID: c_short = 0x80;

const fn supported_spawn_flags() -> c_short {
    let mut flags = POSIX_SPAWN_RESETIDS
        | POSIX_SPAWN_SETPGROUP
        | POSIX_SPAWN_SETSIGDEF
        | POSIX_SPAWN_SETSIGMASK
        | POSIX_SPAWN_SETSCHEDPARAM
        | POSIX_SPAWN_SETSCHEDULER;

    #[cfg(any(
        target_env = "gnu",
        target_env = "musl",
        target_env = "uclibc",
        target_env = "",
    ))]
    {
        flags |= POSIX_SPAWN_USEVFORK;
    }

    {
        flags |= POSIX_SPAWN_SETSID;
    }

    flags
}

struct SpawnAttributes {
    flags: c_short,
    process_group: pid_t,
    signal_default: Vec<u8>,
    signal_mask: Vec<u8>,
    scheduler_policy: c_int,
    scheduler_parameters: libc::sched_param,
}

fn create_sched_param(priority: libc::c_int) -> libc::sched_param {
    // Zero-initializing handles hidden/private padding fields on musl, BSD, etc.
    let mut param = unsafe { core::mem::MaybeUninit::<libc::sched_param>::zeroed().assume_init() };
    param.sched_priority = priority;
    param
}

impl SpawnAttributes {
    fn defaults() -> Self {
        Self {
            flags: 0,
            process_group: 0,
            // These sets are unused while their corresponding flags are clear.
            // A null attrp therefore needs no allocation.
            signal_default: Vec::new(),
            signal_mask: Vec::new(),
            scheduler_policy: libc::SCHED_OTHER,
            scheduler_parameters: create_sched_param(0),
        }
    }

    fn new() -> Result<Self, c_int> {
        let signal_set_size = core::mem::size_of::<sigset_t>();
        let mut attributes = Self::defaults();
        attributes
            .signal_default
            .try_reserve_exact(signal_set_size)
            .map_err(|_| libc::ENOMEM)?;
        attributes
            .signal_mask
            .try_reserve_exact(signal_set_size)
            .map_err(|_| libc::ENOMEM)?;
        attributes.signal_default.resize(signal_set_size, 0);
        attributes.signal_mask.resize(signal_set_size, 0);
        Ok(attributes)
    }

    fn try_clone(&self) -> Result<Self, c_int> {
        let mut signal_default = Vec::new();
        let mut signal_mask = Vec::new();
        signal_default
            .try_reserve_exact(self.signal_default.len())
            .map_err(|_| libc::ENOMEM)?;
        signal_mask
            .try_reserve_exact(self.signal_mask.len())
            .map_err(|_| libc::ENOMEM)?;
        signal_default.extend_from_slice(&self.signal_default);
        signal_mask.extend_from_slice(&self.signal_mask);
        Ok(Self {
            flags: self.flags,
            process_group: self.process_group,
            signal_default,
            signal_mask,
            scheduler_policy: self.scheduler_policy,
            scheduler_parameters: self.scheduler_parameters,
        })
    }
}

enum SpawnFileAction {
    Close(c_int),
    Dup2 {
        old_fd: c_int,
        new_fd: c_int,
    },
    Open {
        fd: c_int,
        path: CString,
        oflag: c_int,
        mode: libc::mode_t,
    },
    Chdir(CString),
    Fchdir(c_int),
}

struct SpawnRegistry {
    attributes: Vec<(usize, SpawnAttributes)>,
    file_actions: Vec<(usize, Vec<SpawnFileAction>)>,
}

impl SpawnRegistry {
    const fn new() -> Self {
        Self {
            attributes: Vec::new(),
            file_actions: Vec::new(),
        }
    }
}

struct LockedRegistry {
    locked: AtomicBool,
    value: UnsafeCell<SpawnRegistry>,
}

unsafe impl Sync for LockedRegistry {}

static SPAWN_REGISTRY: LockedRegistry = LockedRegistry {
    locked: AtomicBool::new(false),
    value: UnsafeCell::new(SpawnRegistry::new()),
};

struct RegistryUnlock;

impl Drop for RegistryUnlock {
    fn drop(&mut self) {
        SPAWN_REGISTRY.locked.store(false, Ordering::Release);
    }
}

fn with_registry<R>(operation: impl FnOnce(&mut SpawnRegistry) -> R) -> R {
    while SPAWN_REGISTRY
        .locked
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let _unlock = RegistryUnlock;
    // SAFETY: the atomic spin lock exclusively protects this UnsafeCell.
    operation(unsafe { &mut *SPAWN_REGISTRY.value.get() })
}

fn posix_error(error: rustix::io::Errno) -> c_int {
    error.raw_os_error()
}

// The 32-bit Linux ABIs use the *32 variants for full-width uid_t/gid_t.
// Their legacy setresuid/setresgid syscall numbers truncate IDs to 16 bits.
#[cfg(any(target_arch = "x86", target_arch = "arm"))]
const LINUX_SYSNO_SETRESUID: Sysno = Sysno::setresuid32;
#[cfg(any(target_arch = "x86", target_arch = "arm"))]
const LINUX_SYSNO_SETRESGID: Sysno = Sysno::setresgid32;
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
const LINUX_SYSNO_SETRESUID: Sysno = Sysno::setresuid;
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
const LINUX_SYSNO_SETRESGID: Sysno = Sysno::setresgid;

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "arm",
    target_arch = "x86",
))]
unsafe fn linux_sched_setparam(parameter: &libc::sched_param) -> Result<(), c_int> {
    let result = syscall3(
        Sysno::sched_setparam,
        0,
        parameter as *const libc::sched_param as usize,
        0,
    );
    result.map(|_| ()).map_err(|error| error.into_raw())
}

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "arm",
    target_arch = "x86",
))]
unsafe fn linux_sched_setscheduler(
    policy: c_int,
    parameter: &libc::sched_param,
) -> Result<(), c_int> {
    let result = syscall3(
        Sysno::sched_setscheduler,
        0,
        policy as usize,
        parameter as *const libc::sched_param as usize,
    );
    result.map(|_| ()).map_err(|error| error.into_raw())
}

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "arm",
    target_arch = "x86",
)))]
unsafe fn linux_sched_setparam(_parameter: &libc::sched_param) -> Result<(), c_int> {
    Err(libc::ENOSYS)
}

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "arm",
    target_arch = "x86",
)))]
unsafe fn linux_sched_setscheduler(
    _policy: c_int,
    _parameter: &libc::sched_param,
) -> Result<(), c_int> {
    Err(libc::ENOSYS)
}

// `posix_spawn_file_actions_adddup2(fd, fd)` has stronger semantics than
// `dup2(fd, fd)`: the descriptor must survive exec, so FD_CLOEXEC is cleared.
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "arm",
    target_arch = "x86",
))]
unsafe fn linux_fcntl_getfd(fd: c_int) -> Result<c_int, c_int> {
    let result = syscall3(Sysno::fcntl, fd as usize, libc::F_GETFD as usize, 0);
    result
        .map(|value| value as c_int)
        .map_err(|error| error.into_raw())
}

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "arm",
    target_arch = "x86",
))]
unsafe fn linux_fcntl_setfd(fd: c_int, flags: c_int) -> Result<(), c_int> {
    let result = syscall3(
        Sysno::fcntl,
        fd as usize,
        libc::F_SETFD as usize,
        flags as usize,
    );
    result.map(|_| ()).map_err(|error| error.into_raw())
}

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "arm",
    target_arch = "x86",
)))]
unsafe fn linux_fcntl_getfd(_fd: c_int) -> Result<c_int, c_int> {
    Err(libc::ENOSYS)
}

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "arm",
    target_arch = "x86",
)))]
unsafe fn linux_fcntl_setfd(_fd: c_int, _flags: c_int) -> Result<(), c_int> {
    Err(libc::ENOSYS)
}

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "arm",
    target_arch = "x86",
))]
unsafe fn linux_dup2(old_fd: c_int, new_fd: c_int) -> Result<(), c_int> {
    if old_fd == new_fd {
        let descriptor_flags = linux_fcntl_getfd(old_fd)?;
        linux_fcntl_setfd(old_fd, descriptor_flags & !libc::FD_CLOEXEC)
    } else {
        #[cfg(any(target_arch = "x86_64", target_arch = "arm", target_arch = "x86"))]
        let result = syscall3(Sysno::dup2, old_fd as usize, new_fd as usize, 0);

        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        let result = syscall3(Sysno::dup3, old_fd as usize, new_fd as usize, 0);

        result.map(|_| ()).map_err(|error| error.into_raw())
    }
}
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "arm",
    target_arch = "x86",
)))]
unsafe fn linux_dup2(_old_fd: c_int, _new_fd: c_int) -> Result<(), c_int> {
    Err(libc::ENOSYS)
}

fn register_attribute(pointer: *mut c_void) -> c_int {
    if pointer.is_null() {
        libc::EINVAL
    } else {
        let key = pointer as usize;
        with_registry(|registry| {
            if registry
                .attributes
                .iter()
                .any(|(address, _)| *address == key)
            {
                libc::EBUSY
            } else if registry.attributes.try_reserve(1).is_err() {
                libc::ENOMEM
            } else {
                match SpawnAttributes::new() {
                    Ok(attributes) => {
                        registry.attributes.push((key, attributes));
                        0
                    }
                    Err(error) => error,
                }
            }
        })
    }
}

fn register_file_actions(pointer: *mut c_void) -> c_int {
    if pointer.is_null() {
        libc::EINVAL
    } else {
        let key = pointer as usize;
        with_registry(|registry| {
            if registry
                .file_actions
                .iter()
                .any(|(address, _)| *address == key)
            {
                libc::EBUSY
            } else if registry.file_actions.try_reserve(1).is_err() {
                libc::ENOMEM
            } else {
                registry.file_actions.push((key, Vec::new()));
                0
            }
        })
    }
}

fn append_file_action(pointer: *mut c_void, action: SpawnFileAction) -> c_int {
    if pointer.is_null() {
        libc::EINVAL
    } else {
        let key = pointer as usize;
        with_registry(|registry| {
            if let Some((_, actions)) = registry
                .file_actions
                .iter_mut()
                .find(|(address, _)| *address == key)
            {
                if actions.try_reserve(1).is_err() {
                    libc::ENOMEM
                } else {
                    actions.push(action);
                    0
                }
            } else {
                libc::EINVAL
            }
        })
    }
}

fn try_clone_file_action(action: &SpawnFileAction) -> Result<SpawnFileAction, c_int> {
    match action {
        SpawnFileAction::Close(fd) => Ok(SpawnFileAction::Close(*fd)),
        SpawnFileAction::Dup2 { old_fd, new_fd } => Ok(SpawnFileAction::Dup2 {
            old_fd: *old_fd,
            new_fd: *new_fd,
        }),
        SpawnFileAction::Open {
            fd,
            path,
            oflag,
            mode,
        } => {
            let bytes = path.as_bytes_with_nul();
            let mut copy = Vec::new();
            copy.try_reserve_exact(bytes.len())
                .map_err(|_| libc::ENOMEM)?;
            copy.extend_from_slice(bytes);
            let copied_path = CString::from_vec_with_nul(copy).map_err(|_| libc::EINVAL)?;
            Ok(SpawnFileAction::Open {
                fd: *fd,
                path: copied_path,
                oflag: *oflag,
                mode: *mode,
            })
        }
        SpawnFileAction::Chdir(path) => {
            let bytes = path.as_bytes_with_nul();
            let mut copy = Vec::new();
            copy.try_reserve_exact(bytes.len())
                .map_err(|_| libc::ENOMEM)?;
            copy.extend_from_slice(bytes);
            CString::from_vec_with_nul(copy)
                .map(SpawnFileAction::Chdir)
                .map_err(|_| libc::EINVAL)
        }
        SpawnFileAction::Fchdir(fd) => Ok(SpawnFileAction::Fchdir(*fd)),
    }
}

fn snapshot_spawn_state(
    actions: *const c_void,
    attributes: *const c_void,
) -> Result<(Vec<SpawnFileAction>, SpawnAttributes), c_int> {
    with_registry(|registry| {
        let copied_attributes = if attributes.is_null() {
            SpawnAttributes::defaults()
        } else {
            match registry
                .attributes
                .iter()
                .find(|(address, _)| *address == attributes as usize)
            {
                Some((_, value)) => value.try_clone(),
                None => Err(libc::EINVAL),
            }?
        };

        let mut copied_actions = Vec::new();
        if !actions.is_null() {
            let source_actions = registry
                .file_actions
                .iter()
                .find(|(address, _)| *address == actions as usize)
                .map(|(_, actions)| actions)
                .ok_or(libc::EINVAL)?;
            copied_actions
                .try_reserve_exact(source_actions.len())
                .map_err(|_| libc::ENOMEM)?;
            for action in source_actions {
                copied_actions.push(try_clone_file_action(action)?);
            }
        }
        Ok((copied_actions, copied_attributes))
    })
}
#[no_mangle]
unsafe extern "C" fn posix_spawnattr_init(pointer: *mut c_void) -> c_int {
    register_attribute(pointer)
}

#[no_mangle]
unsafe extern "C" fn posix_spawnattr_destroy(pointer: *mut c_void) -> c_int {
    if pointer.is_null() {
        libc::EINVAL
    } else {
        let key = pointer as usize;
        with_registry(|registry| {
            if let Some(index) = registry
                .attributes
                .iter()
                .position(|(address, _)| *address == key)
            {
                registry.attributes.swap_remove(index);
                0
            } else {
                libc::EINVAL
            }
        })
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawnattr_setflags(pointer: *mut c_void, flags: c_short) -> c_int {
    if pointer.is_null() || flags & !supported_spawn_flags() != 0 {
        libc::EINVAL
    } else {
        let key = pointer as usize;
        with_registry(|registry| {
            if let Some((_, attributes)) = registry
                .attributes
                .iter_mut()
                .find(|(address, _)| *address == key)
            {
                attributes.flags = flags;
                0
            } else {
                libc::EINVAL
            }
        })
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawnattr_setsigdefault(
    pointer: *mut c_void,
    signal_set: *const sigset_t,
) -> c_int {
    if pointer.is_null() || signal_set.is_null() {
        libc::EINVAL
    } else {
        let mut copy = Vec::new();
        if copy
            .try_reserve_exact(core::mem::size_of::<sigset_t>())
            .is_err()
        {
            libc::ENOMEM
        } else {
            // SAFETY: POSIX requires signal_set to point to a valid sigset_t.
            let source = unsafe {
                core::slice::from_raw_parts(
                    signal_set.cast::<u8>(),
                    core::mem::size_of::<sigset_t>(),
                )
            };
            copy.extend_from_slice(source);

            let key = pointer as usize;
            with_registry(|registry| {
                if let Some((_, attributes)) = registry
                    .attributes
                    .iter_mut()
                    .find(|(address, _)| *address == key)
                {
                    attributes.signal_default = copy;
                    0
                } else {
                    libc::EINVAL
                }
            })
        }
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawnattr_setsigmask(
    pointer: *mut c_void,
    signal_set: *const sigset_t,
) -> c_int {
    if pointer.is_null() || signal_set.is_null() {
        libc::EINVAL
    } else {
        let mut copy = Vec::new();
        if copy
            .try_reserve_exact(core::mem::size_of::<sigset_t>())
            .is_err()
        {
            libc::ENOMEM
        } else {
            // SAFETY: POSIX requires signal_set to point to a valid sigset_t.
            let source = unsafe {
                core::slice::from_raw_parts(
                    signal_set.cast::<u8>(),
                    core::mem::size_of::<sigset_t>(),
                )
            };
            copy.extend_from_slice(source);

            let key = pointer as usize;
            with_registry(|registry| {
                if let Some((_, attributes)) = registry
                    .attributes
                    .iter_mut()
                    .find(|(address, _)| *address == key)
                {
                    attributes.signal_mask = copy;
                    0
                } else {
                    libc::EINVAL
                }
            })
        }
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawnattr_setpgroup(
    pointer: *mut c_void,
    process_group: pid_t,
) -> c_int {
    if pointer.is_null() || process_group < 0 {
        libc::EINVAL
    } else {
        let key = pointer as usize;
        with_registry(|registry| {
            if let Some((_, attributes)) = registry
                .attributes
                .iter_mut()
                .find(|(address, _)| *address == key)
            {
                attributes.process_group = process_group;
                0
            } else {
                libc::EINVAL
            }
        })
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawnattr_getflags(
    pointer: *const c_void,
    flags: *mut c_short,
) -> c_int {
    if pointer.is_null() || flags.is_null() {
        libc::EINVAL
    } else {
        let key = pointer as usize;
        with_registry(|registry| {
            if let Some((_, attributes)) = registry
                .attributes
                .iter()
                .find(|(address, _)| *address == key)
            {
                unsafe { *flags = attributes.flags };
                0
            } else {
                libc::EINVAL
            }
        })
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawnattr_getpgroup(
    pointer: *const c_void,
    process_group: *mut pid_t,
) -> c_int {
    if pointer.is_null() || process_group.is_null() {
        libc::EINVAL
    } else {
        let key = pointer as usize;
        with_registry(|registry| {
            if let Some((_, attributes)) = registry
                .attributes
                .iter()
                .find(|(address, _)| *address == key)
            {
                unsafe { *process_group = attributes.process_group };
                0
            } else {
                libc::EINVAL
            }
        })
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawnattr_getsigdefault(
    pointer: *const c_void,
    signal_set: *mut sigset_t,
) -> c_int {
    if pointer.is_null() || signal_set.is_null() {
        libc::EINVAL
    } else {
        let key = pointer as usize;
        with_registry(|registry| {
            if let Some((_, attributes)) = registry
                .attributes
                .iter()
                .find(|(address, _)| *address == key)
            {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        attributes.signal_default.as_ptr(),
                        signal_set.cast::<u8>(),
                        core::mem::size_of::<sigset_t>(),
                    );
                }
                0
            } else {
                libc::EINVAL
            }
        })
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawnattr_getsigmask(
    pointer: *const c_void,
    signal_set: *mut sigset_t,
) -> c_int {
    if pointer.is_null() || signal_set.is_null() {
        libc::EINVAL
    } else {
        let key = pointer as usize;
        with_registry(|registry| {
            if let Some((_, attributes)) = registry
                .attributes
                .iter()
                .find(|(address, _)| *address == key)
            {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        attributes.signal_mask.as_ptr(),
                        signal_set.cast::<u8>(),
                        core::mem::size_of::<sigset_t>(),
                    );
                }
                0
            } else {
                libc::EINVAL
            }
        })
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawnattr_setschedparam(
    pointer: *mut c_void,
    parameter: *const libc::sched_param,
) -> c_int {
    if pointer.is_null() || parameter.is_null() {
        libc::EINVAL
    } else {
        let value = unsafe { core::ptr::read(parameter) };
        let key = pointer as usize;
        with_registry(|registry| {
            if let Some((_, attributes)) = registry
                .attributes
                .iter_mut()
                .find(|(address, _)| *address == key)
            {
                attributes.scheduler_parameters = value;
                0
            } else {
                libc::EINVAL
            }
        })
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawnattr_getschedparam(
    pointer: *const c_void,
    parameter: *mut libc::sched_param,
) -> c_int {
    if pointer.is_null() || parameter.is_null() {
        libc::EINVAL
    } else {
        let key = pointer as usize;
        with_registry(|registry| {
            if let Some((_, attributes)) = registry
                .attributes
                .iter()
                .find(|(address, _)| *address == key)
            {
                unsafe { core::ptr::write(parameter, attributes.scheduler_parameters) };
                0
            } else {
                libc::EINVAL
            }
        })
    }
}

fn valid_scheduler_policy(policy: c_int) -> bool {
    policy == libc::SCHED_OTHER || policy == libc::SCHED_FIFO || policy == libc::SCHED_RR
}

#[no_mangle]
unsafe extern "C" fn posix_spawnattr_setschedpolicy(pointer: *mut c_void, policy: c_int) -> c_int {
    if pointer.is_null() || !valid_scheduler_policy(policy) {
        libc::EINVAL
    } else {
        let key = pointer as usize;
        with_registry(|registry| {
            if let Some((_, attributes)) = registry
                .attributes
                .iter_mut()
                .find(|(address, _)| *address == key)
            {
                attributes.scheduler_policy = policy;
                0
            } else {
                libc::EINVAL
            }
        })
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawnattr_getschedpolicy(
    pointer: *const c_void,
    policy: *mut c_int,
) -> c_int {
    if pointer.is_null() || policy.is_null() {
        libc::EINVAL
    } else {
        let key = pointer as usize;
        with_registry(|registry| {
            if let Some((_, attributes)) = registry
                .attributes
                .iter()
                .find(|(address, _)| *address == key)
            {
                unsafe { *policy = attributes.scheduler_policy };
                0
            } else {
                libc::EINVAL
            }
        })
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawn_file_actions_init(pointer: *mut c_void) -> c_int {
    register_file_actions(pointer)
}

#[no_mangle]
unsafe extern "C" fn posix_spawn_file_actions_destroy(pointer: *mut c_void) -> c_int {
    if pointer.is_null() {
        libc::EINVAL
    } else {
        let key = pointer as usize;
        with_registry(|registry| {
            if let Some(index) = registry
                .file_actions
                .iter()
                .position(|(address, _)| *address == key)
            {
                registry.file_actions.swap_remove(index);
                0
            } else {
                libc::EINVAL
            }
        })
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawn_file_actions_addclose(pointer: *mut c_void, fd: c_int) -> c_int {
    // Unlike addopen/adddup2, addclose intentionally does not impose the
    // current RLIMIT_NOFILE bound: an existing descriptor can remain open
    // after the soft limit is lowered, and callers must still be able to
    // request that it be closed in the spawned child.
    if pointer.is_null() {
        libc::EINVAL
    } else if fd < 0 {
        libc::EBADF
    } else {
        append_file_action(pointer, SpawnFileAction::Close(fd))
    }
}

fn fd_below_open_max(fd: c_int) -> bool {
    if fd < 0 {
        false
    } else {
        match rustix::process::getrlimit(rustix::process::Resource::Nofile).current {
            Some(limit) => (fd as u64) < limit,
            None => true,
        }
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawn_file_actions_adddup2(
    pointer: *mut c_void,
    old_fd: c_int,
    new_fd: c_int,
) -> c_int {
    if pointer.is_null() {
        libc::EINVAL
    } else if !fd_below_open_max(old_fd) || !fd_below_open_max(new_fd) {
        libc::EBADF
    } else {
        append_file_action(pointer, SpawnFileAction::Dup2 { old_fd, new_fd })
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawn_file_actions_addopen(
    pointer: *mut c_void,
    fd: c_int,
    path: *const c_char,
    oflag: c_int,
    mode: libc::mode_t,
) -> c_int {
    if pointer.is_null() || path.is_null() {
        libc::EINVAL
    } else if !fd_below_open_max(fd) {
        libc::EBADF
    } else {
        let bytes = unsafe { CStr::from_ptr(path) }.to_bytes_with_nul();
        let mut owned = Vec::new();
        if owned.try_reserve_exact(bytes.len()).is_err() {
            libc::ENOMEM
        } else {
            owned.extend_from_slice(bytes);
            match CString::from_vec_with_nul(owned) {
                Ok(path) => append_file_action(
                    pointer,
                    SpawnFileAction::Open {
                        fd,
                        path,
                        oflag,
                        mode,
                    },
                ),
                Err(_) => libc::EINVAL,
            }
        }
    }
}

fn add_chdir_action(pointer: *mut c_void, path: *const c_char) -> c_int {
    if pointer.is_null() || path.is_null() {
        libc::EINVAL
    } else {
        // SAFETY: POSIX requires path to be a valid NUL-terminated string.
        let bytes = unsafe { CStr::from_ptr(path) }.to_bytes_with_nul();
        let mut owned = Vec::new();
        if owned.try_reserve_exact(bytes.len()).is_err() {
            libc::ENOMEM
        } else {
            owned.extend_from_slice(bytes);
            match CString::from_vec_with_nul(owned) {
                Ok(path) => append_file_action(pointer, SpawnFileAction::Chdir(path)),
                Err(_) => libc::EINVAL,
            }
        }
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawn_file_actions_addchdir(
    pointer: *mut c_void,
    path: *const c_char,
) -> c_int {
    add_chdir_action(pointer, path)
}

#[no_mangle]
unsafe extern "C" fn posix_spawn_file_actions_addchdir_np(
    pointer: *mut c_void,
    path: *const c_char,
) -> c_int {
    add_chdir_action(pointer, path)
}

fn add_fchdir_action(pointer: *mut c_void, fd: c_int) -> c_int {
    if pointer.is_null() {
        libc::EINVAL
    } else if fd < 0 {
        libc::EBADF
    } else {
        append_file_action(pointer, SpawnFileAction::Fchdir(fd))
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawn_file_actions_addfchdir(pointer: *mut c_void, fd: c_int) -> c_int {
    add_fchdir_action(pointer, fd)
}

#[no_mangle]
unsafe extern "C" fn posix_spawn_file_actions_addfchdir_np(
    pointer: *mut c_void,
    fd: c_int,
) -> c_int {
    add_fchdir_action(pointer, fd)
}

fn file_actions_reference_fd(actions: &[SpawnFileAction], fd: c_int) -> bool {
    actions.iter().any(|action| match action {
        SpawnFileAction::Close(action_fd) => *action_fd == fd,
        SpawnFileAction::Dup2 { old_fd, new_fd } => *old_fd == fd || *new_fd == fd,
        SpawnFileAction::Open { fd: action_fd, .. } => *action_fd == fd,
        SpawnFileAction::Chdir(_) => false,
        SpawnFileAction::Fchdir(action_fd) => *action_fd == fd,
    })
}

/// Duplicate an internal descriptor to a number that no caller-supplied file
/// action can close, overwrite, or use as a source. This avoids reserving all
/// descriptors up to the largest action FD (which could be very large even
/// when that FD is invalid).
fn duplicate_internal_fd(
    source: &rustix::fd::OwnedFd,
    actions: &[SpawnFileAction],
    other_internal_fd: Option<c_int>,
) -> Result<rustix::fd::OwnedFd, c_int> {
    let mut minimum = 3;
    loop {
        let duplicate = rustix::io::fcntl_dupfd_cloexec(source, minimum).map_err(posix_error)?;
        let fd = duplicate.as_raw_fd();
        if !file_actions_reference_fd(actions, fd) && other_internal_fd != Some(fd) {
            return Ok(duplicate);
        }
        drop(duplicate);
        minimum = fd.checked_add(1).ok_or(libc::EMFILE)?;
    }
}

fn path_candidates(file: &CStr, search_path: bool) -> Result<Vec<CString>, c_int> {
    let file_bytes = file.to_bytes();
    if file_bytes.is_empty() {
        Err(libc::ENOENT)
    } else if !search_path || file_bytes.contains(&b'/') {
        let allocation_size = file_bytes.len().checked_add(1).ok_or(libc::ENOMEM)?;
        let mut path = Vec::new();
        path.try_reserve_exact(allocation_size)
            .map_err(|_| libc::ENOMEM)?;
        path.extend_from_slice(file_bytes);
        path.push(0);
        let path = CString::from_vec_with_nul(path).map_err(|_| libc::EINVAL)?;

        let mut paths = Vec::new();
        paths.try_reserve_exact(1).map_err(|_| libc::ENOMEM)?;
        paths.push(path);
        Ok(paths)
    } else {
        const DEFAULT_PATH: &[u8] = b"/bin:/usr/bin";
        let current_path = current_path()?;
        let path_value = current_path.as_deref().unwrap_or(DEFAULT_PATH);
        let mut paths = Vec::new();
        for directory in path_value.split(|byte| *byte == b':') {
            let mut candidate = Vec::new();
            let needs_separator = !directory.is_empty() && directory.last() != Some(&b'/');
            let required = directory
                .len()
                .checked_add(usize::from(needs_separator))
                .and_then(|length| length.checked_add(file_bytes.len()))
                .and_then(|length| length.checked_add(1))
                .ok_or(libc::ENOMEM)?;
            candidate
                .try_reserve_exact(required)
                .map_err(|_| libc::ENOMEM)?;
            candidate.extend_from_slice(directory);
            if needs_separator {
                candidate.push(b'/');
            }
            candidate.extend_from_slice(file_bytes);
            candidate.push(0);
            let candidate = CString::from_vec_with_nul(candidate).map_err(|_| libc::EINVAL)?;
            paths.try_reserve(1).map_err(|_| libc::ENOMEM)?;
            paths.push(candidate);
        }
        Ok(paths)
    }
}

fn current_path() -> Result<Option<Vec<u8>>, c_int> {
    unsafe {
        let mut entry = crate::env::load_environ();
        if !entry.is_null() {
            while !(*entry).is_null() {
                let bytes = CStr::from_ptr(*entry).to_bytes();
                if bytes.len() >= 5 && &bytes[..5] == b"PATH=" {
                    let value = &bytes[5..];
                    let mut copy = Vec::new();
                    copy.try_reserve_exact(value.len())
                        .map_err(|_| libc::ENOMEM)?;
                    copy.extend_from_slice(value);
                    return Ok(Some(copy));
                }
                entry = entry.add(1);
            }
        }
    }
    Ok(None)
}
fn signal_is_member(set: &[u8], signal: usize) -> bool {
    if signal != 0 {
        let word_bytes = core::mem::size_of::<usize>();
        let bit = signal - 1;
        let word_index = bit / (word_bytes * 8);
        let bit_in_word = bit % (word_bytes * 8);
        let byte_offset = word_index * word_bytes;
        if let Some(end) = byte_offset.checked_add(word_bytes) {
            if end <= set.len() {
                let mut word = 0usize;
                // SAFETY: the checked slice range is exactly the native usize width.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        set.as_ptr().add(byte_offset),
                        (&mut word as *mut usize).cast::<u8>(),
                        word_bytes,
                    );
                }
                return word & (1usize << bit_in_word) != 0;
            }
        }
    }
    false
}

fn apply_child_signal_dispositions(default_set: Option<&[u8]>) -> Result<(), c_int> {
    use rustix::runtime::{kernel_sig_ign, KernelSigaction, KERNEL_SIG_DFL};

    // Linux's kernel signal set is sized for the kernel ABI (currently 64
    // signal numbers), unlike libc's larger, ABI-stable sigset_t.
    let signal_count = core::mem::size_of::<rustix::runtime::KernelSigSet>() * 8;
    for signal_number in 1..=signal_count {
        if signal_number != libc::SIGKILL as usize && signal_number != libc::SIGSTOP as usize {
            let signal =
                unsafe { rustix::process::Signal::from_raw_unchecked(signal_number as c_int) };
            match unsafe { rustix::runtime::kernel_sigaction(signal, None) } {
                Ok(old_action) => {
                    let requested_default = default_set
                        .map(|set| signal_is_member(set, signal_number))
                        .unwrap_or(false);
                    #[allow(unpredictable_function_pointer_comparisons)]
                    let inherited_handler = old_action.sa_handler_kernel != KERNEL_SIG_DFL
                        && old_action.sa_handler_kernel != kernel_sig_ign();

                    // A fork child must not run an inherited application signal handler
                    // while executing the post-fork setup. Caught handlers are reset by
                    // execve anyway; doing it here prevents them from running before exec.
                    // SIG_IGN is deliberately preserved unless SETSIGDEF requested it.
                    if requested_default || inherited_handler {
                        let mut action: KernelSigaction = unsafe { core::mem::zeroed() };
                        action.sa_handler_kernel = KERNEL_SIG_DFL;
                        if let Err(error) =
                            unsafe { rustix::runtime::kernel_sigaction(signal, Some(action)) }
                        {
                            if error != rustix::io::Errno::INVAL {
                                Err(posix_error(error))?;
                            }
                        }
                    }
                }
                // Linux reserves some signal numbers for its threading ABI.
                // They are not valid signals for applications to manipulate.
                Err(error) if error == rustix::io::Errno::INVAL => {}
                Err(error) => Err(posix_error(error))?,
            };
        }
    }
    Ok(())
}

fn apply_child_signal_mask(
    requested_set: Option<&[u8]>,
    inherited_mask: &rustix::runtime::KernelSigSet,
) -> Result<(), c_int> {
    let requested_mask = if let Some(set) = requested_set {
        let mut kernel_set: rustix::runtime::KernelSigSet = unsafe { core::mem::zeroed() };
        let count = core::cmp::min(
            core::mem::size_of::<rustix::runtime::KernelSigSet>(),
            set.len(),
        );
        unsafe {
            core::ptr::copy_nonoverlapping(
                set.as_ptr(),
                (&mut kernel_set as *mut rustix::runtime::KernelSigSet).cast::<u8>(),
                count,
            );
        }
        kernel_set
    } else {
        inherited_mask.clone()
    };

    unsafe {
        rustix::runtime::kernel_sigprocmask(rustix::runtime::How::SETMASK, Some(&requested_mask))
    }
    .map(|_| ())
    .map_err(posix_error)
}

fn block_all_signals() -> Result<rustix::runtime::KernelSigSet, c_int> {
    let mut all_signals: rustix::runtime::KernelSigSet = unsafe { core::mem::zeroed() };
    unsafe {
        core::ptr::write_bytes(
            (&mut all_signals as *mut rustix::runtime::KernelSigSet).cast::<u8>(),
            0xff,
            core::mem::size_of::<rustix::runtime::KernelSigSet>(),
        );
    }
    unsafe { rustix::runtime::kernel_sigprocmask(rustix::runtime::How::BLOCK, Some(&all_signals)) }
        .map_err(posix_error)
}

fn restore_signal_mask(mask: &rustix::runtime::KernelSigSet) -> Result<(), c_int> {
    unsafe { rustix::runtime::kernel_sigprocmask(rustix::runtime::How::SETMASK, Some(mask)) }
        .map(|_| ())
        .map_err(posix_error)
}

fn apply_child_attributes(attributes: &SpawnAttributes) -> Result<(), c_int> {
    let default_set = if attributes.flags & POSIX_SPAWN_SETSIGDEF != 0 {
        Some(attributes.signal_default.as_slice())
    } else {
        None
    };
    apply_child_signal_dispositions(default_set)?;

    if attributes.flags & POSIX_SPAWN_SETSCHEDPARAM != 0
        && attributes.flags & POSIX_SPAWN_SETSCHEDULER == 0
    {
        unsafe { linux_sched_setparam(&attributes.scheduler_parameters) }?;
    }
    if attributes.flags & POSIX_SPAWN_SETSCHEDULER != 0 {
        unsafe {
            linux_sched_setscheduler(
                attributes.scheduler_policy,
                &attributes.scheduler_parameters,
            )
        }?;
    }

    if attributes.flags & POSIX_SPAWN_SETSID != 0 {
        rustix::process::setsid().map_err(posix_error)?;
    }

    if attributes.flags & POSIX_SPAWN_SETPGROUP != 0 {
        let group = match attributes.process_group {
            0 => None,
            process_group => {
                Some(rustix::process::Pid::from_raw(process_group).ok_or(libc::EINVAL)?)
            }
        };
        rustix::process::setpgid(None, group).map_err(posix_error)?;
    }

    if attributes.flags & POSIX_SPAWN_RESETIDS != 0 {
        #[cfg(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "arm",
            target_arch = "x86",
        ))]
        {
            // Reset the effective GID before the effective UID. Use raw
            // syscalls so the post-fork child does not enter thread-library
            // credential synchronization paths.
            let real_gid = rustix::process::getgid();
            let effective_gid = rustix::process::getegid();
            if real_gid != effective_gid {
                let result = unsafe {
                    syscall3(
                        LINUX_SYSNO_SETRESGID,
                        (-1isize) as usize,
                        real_gid.as_raw() as usize,
                        (-1isize) as usize,
                    )
                };
                result.map(|_| ()).map_err(|error| error.into_raw())?;
            }

            let real_uid = rustix::process::getuid();
            let effective_uid = rustix::process::geteuid();
            if real_uid != effective_uid {
                let result = unsafe {
                    syscall3(
                        LINUX_SYSNO_SETRESUID,
                        (-1isize) as usize,
                        real_uid.as_raw() as usize,
                        (-1isize) as usize,
                    )
                };
                result.map(|_| ()).map_err(|error| error.into_raw())?;
            }
        }
        #[cfg(not(any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64",
            target_arch = "arm",
            target_arch = "x86",
        )))]
        {
            Err(libc::ENOSYS)?;
        }
    }

    Ok(())
}

fn apply_child_dup2(old_fd: c_int, new_fd: c_int) -> Result<(), c_int> {
    // The raw syscall handles invalid integer descriptors and implements
    // dup2's atomic close-and-replace semantics without manufacturing a
    // BorrowedFd for a potentially invalid caller-supplied descriptor.
    unsafe { linux_dup2(old_fd, new_fd) }
}

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "arm",
    target_arch = "x86",
))]
unsafe fn linux_fchdir(fd: c_int) -> Result<(), c_int> {
    let result = syscall3(Sysno::fchdir, fd as usize, 0, 0);
    result.map(|_| ()).map_err(|error| error.into_raw())
}

#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64",
    target_arch = "arm",
    target_arch = "x86",
)))]
unsafe fn linux_fchdir(_fd: c_int) -> Result<(), c_int> {
    Err(libc::ENOSYS)
}

fn close_spawn_action_fd(fd: c_int) -> Result<(), c_int> {
    match unsafe { rustix::io::try_close(fd) } {
        Ok(()) => Ok(()),
        Err(error) if error == rustix::io::Errno::BADF => {
            // POSIX.1-2024 makes an already-closed descriptor harmless when
            // its value is in the current descriptor range. A descriptor
            // above the current RLIMIT_NOFILE range still produces EBADF.
            if fd_below_open_max(fd) {
                Ok(())
            } else {
                Err(libc::EBADF)
            }
        }
        Err(error) => Err(posix_error(error)),
    }
}

fn apply_child_file_actions(actions: &[SpawnFileAction]) -> Result<(), c_int> {
    for action in actions {
        match action {
            SpawnFileAction::Close(fd) => close_spawn_action_fd(*fd)?,
            SpawnFileAction::Dup2 { old_fd, new_fd } => {
                apply_child_dup2(*old_fd, *new_fd)?;
            }
            SpawnFileAction::Open {
                fd,
                path,
                oflag,
                mode,
            } => {
                // An addopen action closes the target if it is currently
                // open.  EBADF means there was no descriptor to close; unlike
                // an explicit addclose action, this is not itself an error.
                match unsafe { rustix::io::try_close(*fd) } {
                    Ok(()) => {}
                    Err(error) if error == rustix::io::Errno::BADF => {}
                    Err(error) => Err(posix_error(error))?,
                }

                // Preserve the caller's open flags exactly.  In particular,
                // do not silently add Linux-specific O_LARGEFILE.
                let flags = rustix::fs::OFlags::from_bits_retain(*oflag as u32);
                let mode = rustix::fs::Mode::from_raw_mode(*mode);
                let opened = rustix::fs::open(path.as_c_str(), flags, mode).map_err(posix_error)?;
                let opened_fd = opened.as_raw_fd();

                if opened_fd == *fd {
                    // The descriptor returned by open is already the
                    // requested target.  Transfer ownership to the child
                    // process rather than letting OwnedFd::drop close it.
                    core::mem::forget(opened);
                } else {
                    apply_child_dup2(opened_fd, *fd)?;
                    if oflag & libc::O_CLOEXEC != 0 {
                        let descriptor_flags = unsafe { linux_fcntl_getfd(*fd) }?;
                        unsafe { linux_fcntl_setfd(*fd, descriptor_flags | libc::FD_CLOEXEC) }?;
                    }
                    // The temporary descriptor is no longer needed; `drop`
                    // closes it after its contents have been duplicated.
                    drop(opened);
                }
            }
            SpawnFileAction::Chdir(path) => {
                rustix::process::chdir(path.as_c_str()).map_err(posix_error)?;
            }
            SpawnFileAction::Fchdir(fd) => unsafe { linux_fchdir(*fd) }?,
        }
    }
    Ok(())
}

fn child_report_error(write_end: &rustix::fd::OwnedFd, error: c_int) -> ! {
    let bytes = error.to_ne_bytes();
    let mut written = 0usize;
    while written < bytes.len() {
        match rustix::io::write(write_end, &bytes[written..]) {
            Ok(0) => break,
            Ok(count) => written += count,
            Err(errno) if errno == rustix::io::Errno::INTR => {}
            Err(_) => break,
        }
    }
    rustix::runtime::exit_group(127)
}

fn reap_failed_child(pid: rustix::process::Pid) {
    loop {
        match rustix::process::waitpid(Some(pid), rustix::process::WaitOptions::empty()) {
            Ok(_) => break,
            Err(error) if error == rustix::io::Errno::INTR => {}
            Err(_) => break,
        }
    }
}

unsafe fn posix_spawn_inner(
    pid_output: *mut pid_t,
    file: *const c_char,
    file_actions: *const c_void,
    attributes: *const c_void,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
    search_path: bool,
) -> Result<(), c_int> {
    if file.is_null() || argv.is_null() {
        Err(libc::EINVAL)
    } else {
        // Linux accepts a null envp as an empty environment. Give rustix a valid
        // null-terminated pointer vector while preserving that Linux behavior.
        static EMPTY_ENVIRONMENT: [usize; 1] = [0];
        let child_envp = if envp.is_null() {
            EMPTY_ENVIRONMENT.as_ptr().cast::<*mut c_char>()
        } else {
            envp
        };

        // POSIX_SPAWN_USEVFORK is a historical optimization hint, not a change
        // to the observable spawn contract. Like current glibc, this implementation
        // accepts the flag but uses its normal fork/exec path.
        //
        // Snapshot all caller-owned state before fork. The child must not acquire
        // registry locks or allocate memory between fork and exec.
        let (actions, attributes) = snapshot_spawn_state(file_actions, attributes)?;
        let filename = CStr::from_ptr(file);
        let paths = match path_candidates(filename, search_path)? {
            paths if !paths.is_empty() => paths,
            _ => Err(libc::ENOENT)?,
        };
        // The error pipe's descriptors must not be mentioned by any file action.
        // Otherwise a caller's close/dup2 action could destroy the exec handshake.
        let (pipe_read, pipe_write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).map_err(posix_error)?;
        let read_end = duplicate_internal_fd(&pipe_read, &actions, None)?;
        let write_end = duplicate_internal_fd(&pipe_write, &actions, Some(read_end.as_raw_fd()))?;
        // Do not retain the original pipe descriptors in the parent: if its copy
        // of the write end remains open, the read side can never observe EOF after
        // a successful exec, and the parent blocks forever.
        drop(pipe_read);
        drop(pipe_write);

        let inherited_signal_mask = block_all_signals()?;

        match rustix::runtime::kernel_fork() {
            Err(error) => match restore_signal_mask(&inherited_signal_mask) {
                Ok(()) => Err(posix_error(error)),
                Err(restore_error) => Err(restore_error),
            },
            Ok(rustix::runtime::Fork::ParentOf(child_pid)) => {
                drop(write_end);
                if let Err(error) = restore_signal_mask(&inherited_signal_mask) {
                    drop(read_end);
                    let _ = rustix::process::kill_process(child_pid, rustix::process::Signal::KILL);
                    reap_failed_child(child_pid);
                    Err(error)
                } else {
                    let mut error_bytes = [0u8; core::mem::size_of::<c_int>()];
                    let mut received = 0usize;
                    let mut read_error: Option<c_int> = None;
                    while received < error_bytes.len() {
                        match rustix::io::read(&read_end, &mut error_bytes[received..]) {
                            Ok(0) => break,
                            Ok(count) => received += count,
                            Err(error) if error == rustix::io::Errno::INTR => {}
                            Err(error) => {
                                read_error = Some(posix_error(error));
                                break;
                            }
                        }
                    }
                    drop(read_end);

                    if let Some(error) = read_error {
                        let _ =
                            rustix::process::kill_process(child_pid, rustix::process::Signal::KILL);
                        reap_failed_child(child_pid);
                        Err(error)
                    } else if received == 0 {
                        if !pid_output.is_null() {
                            *pid_output = child_pid.as_raw_pid();
                        }
                        Ok(())
                    } else {
                        reap_failed_child(child_pid);
                        if received == error_bytes.len() {
                            Err(c_int::from_ne_bytes(error_bytes))
                        } else {
                            Err(libc::EIO)
                        }
                    }
                }
            }
            Ok(rustix::runtime::Fork::Child(_pid)) => {
                // Child. Close the read end before any file actions are applied.
                drop(read_end);

                if let Err(error) = apply_child_attributes(&attributes) {
                    child_report_error(&write_end, error);
                }
                // POSIX applies the requested signal mask and dispositions before
                // executing the ordered file actions.  The all-blocked mask used
                // across fork is therefore replaced here, after dispositions and
                // the other spawn attributes have been established.
                let requested_signal_mask = if attributes.flags & POSIX_SPAWN_SETSIGMASK != 0 {
                    Some(attributes.signal_mask.as_slice())
                } else {
                    None
                };
                if let Err(error) =
                    apply_child_signal_mask(requested_signal_mask, &inherited_signal_mask)
                {
                    child_report_error(&write_end, error);
                }
                if let Err(error) = apply_child_file_actions(&actions) {
                    child_report_error(&write_end, error);
                }

                let mut remembered_eacces = false;
                let mut last_error = libc::ENOENT;
                for path in &paths {
                    let error = rustix::runtime::execve(
                        path,
                        argv.cast::<*const u8>(),
                        child_envp.cast::<*const u8>(),
                    );
                    let error_number = error.raw_os_error();
                    // ENOEXEC is intentionally terminal: posix_spawnp does not
                    // perform execvp's historical /bin/sh fallback.
                    if error_number == libc::EACCES {
                        remembered_eacces = true;
                        last_error = error_number;
                    } else if error_number == libc::ENOENT
                        || error_number == libc::ENOTDIR
                        || error_number == libc::ENAMETOOLONG
                        || error_number == libc::ESTALE
                        || error_number == libc::ENODEV
                        || error_number == libc::ETIMEDOUT
                    {
                        last_error = error_number;
                    } else {
                        child_report_error(&write_end, error_number);
                    }
                }

                if remembered_eacces {
                    child_report_error(&write_end, libc::EACCES);
                }
                child_report_error(&write_end, last_error);
            }
        }
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawn(
    pid_output: *mut pid_t,
    path: *const c_char,
    file_actions: *const c_void,
    attributes: *const c_void,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    match posix_spawn_inner(
        pid_output,
        path,
        file_actions,
        attributes,
        argv,
        envp,
        false,
    ) {
        Ok(()) => 0,
        Err(error) => error,
    }
}

#[no_mangle]
unsafe extern "C" fn posix_spawnp(
    pid_output: *mut pid_t,
    file: *const c_char,
    file_actions: *const c_void,
    attributes: *const c_void,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    match posix_spawn_inner(pid_output, file, file_actions, attributes, argv, envp, true) {
        Ok(()) => 0,
        Err(error) => error,
    }
}
