use super::{report, Body, Channel};
#[cfg(all(feature = "system-process-control", not(feature = "system-process-ipc-ended")))]
use super::submit;

const PROCESS: &[u8] = b"::ea::core::process_create";
const THREAD: &[u8] = b"::ea::core::thread_create";
const CREATE: u8 = 14;
const INITIAL_THREAD: u8 = 17;
#[cfg(feature = "system-process-control")]
const CONTROL: u8 = 19;
#[cfg(feature = "system-process-control")]
const TERMINATE: &[u8] = b"::ea::core::process_terminate";

#[cfg(all(feature = "system-linux-application", any(feature = "system-process-test", feature = "system-process-control")))]
compile_error!("Linux application startup cannot use the native process probe");

#[cfg(not(feature = "system-linux-application"))]
fn initial_entry() -> u64 {
    if cfg!(feature = "system-process-share") {
        0x35000
    } else if cfg!(feature = "system-process-ipc") {
        0x31000
    } else {
        0x10000
    }
}

const CHILD: u8 = 13;
const THREAD_ID: u8 = 30;

fn create(channel: Channel, serial: u8, args: &Body) -> bool {
    let child = Body::new(&[]).reference(CHILD, channel.epoch());
    super::expect_value(channel, serial, CREATE, PROCESS, args, [2, 1, 0], &child)
}

fn start(channel: Channel, serial: u8, args: &Body) -> bool {
    let thread = Body::new(&[]).reference(THREAD_ID, channel.epoch());
    super::expect_value(channel, serial, INITIAL_THREAD, THREAD, args, [2, 1, 0], &thread)
}

pub(super) fn run(channel: Channel) -> bool {
    // 親、署名済みの VM 構成、初期コード。アプリの保存領域には触れない。
    let image: &[u8] = if cfg!(feature = "system-linux-application") {
        b"linux-application"
    } else {
        b"bootstrap"
    };
    let process = Body::new(&[0x83]).reference(1, 1).operation(image).reference(15, channel.epoch());
    let thread = Body::new(&[0x83]).reference(CHILD, channel.epoch());
    // Linux の実行位置は検証済み ELF に従い、System から物理アドレスを渡さない。
    #[cfg(feature = "system-linux-application")]
    let thread = thread.operation(b"pvh");
    #[cfg(not(feature = "system-linux-application"))]
    let thread = thread.number(initial_entry());
    let thread = thread.reference(18, channel.epoch());

    #[cfg(feature = "system-process-test")]
    if !check_limits(channel, &process, &thread) {
        return false;
    }
    #[cfg(not(feature = "system-process-test"))]
    if !create(channel, 1, &process) || !start(channel, 2, &thread) {
        return false;
    }

    if !report(b"IPM initial thread committed\n") {
        return false;
    }
    // 試験時だけ子に実行機会を渡す。成否は両端の受領記録で確認する。
    #[cfg(all(feature = "system-process-share", feature = "system-process-test"))]
    for _ in 0..64 {
        use crate::domain_hypercall::invoke;
        use mnu_abi::hypervisor::HypercallNumber;

        unsafe { invoke(channel.backend, HypercallNumber::Yield, 0, 0, 0) };
    }
    #[cfg(feature = "system-process-share")]
    if !super::domain_ipc::map_share(channel.backend, channel.session) {
        return false;
    }
    #[cfg(all(feature = "system-process-share", feature = "system-process-test"))]
    if !report(b"IPM application mapping reference verified once\n") {
        return false;
    }
    #[cfg(feature = "system-process-ipc-cancel")]
    return terminate_unread(channel);

    #[cfg(all(feature = "system-process-ipc", not(feature = "system-process-ipc-cancel")))]
    return super::domain_ipc::receive(channel.backend, channel.session, || {
        report(b"IPM application message received\n") && stop_child(channel, &thread)
    });
    #[cfg(all(feature = "system-process-control", not(feature = "system-process-ipc")))]
    return stop_child(channel, &thread);
    #[cfg(not(feature = "system-process-control"))]
    true
}

#[cfg(feature = "system-process-test")]
fn check_limits(channel: Channel, process: &Body, thread: &Body) -> bool {
    use super::expect;
    const DENIED: [u8; 3] = [0, 2, 1];

    let epoch = channel.epoch();
    let previous = if epoch == 1 { 2 } else { 1 };
    let other = Body::new(&[0x83]).reference(1, 1).operation(b"bootstrap2").reference(15, epoch);
    let stale = Body::new(&[0x83]).reference(1, 1).operation(b"bootstrap").reference(15, previous);
    let entry = Body::new(&[0x83]).reference(CHILD, epoch).number(0x10010).reference(18, epoch);
    let stack = Body::new(&[0x83]).reference(CHILD, epoch).number(initial_entry()).reference(18, previous);

    // 生成前の実行と、別の構成・コードに対する生成を許可しない。
    if !expect(channel, 1, INITIAL_THREAD, THREAD, thread, DENIED)
        || !expect(channel, 2, CREATE, PROCESS, &other, DENIED)
        || !expect(channel, 3, CREATE, PROCESS, &stale, DENIED)
        || !create(channel, 4, process)
    {
        return false;
    }

    // 生成資格の使い回しと、署名された初期状態の差し替えを拒否する。
    expect(channel, 5, CREATE, PROCESS, process, DENIED)
        && expect(channel, 6, CREATE, THREAD, thread, DENIED)
        && expect(channel, 7, INITIAL_THREAD, THREAD, &entry, DENIED)
        && expect(channel, 8, INITIAL_THREAD, THREAD, &stack, DENIED)
        && start(channel, 9, thread)
        && expect(channel, 10, INITIAL_THREAD, THREAD, thread, DENIED)
        && report(b"IPM process limits verified\n")
}

#[cfg(feature = "system-process-ipc-cancel")]
fn terminate_unread(channel: Channel) -> bool {
    use crate::domain_hypercall::invoke;
    use mnu_abi::hypervisor::HypercallNumber;

    // 子へ実行機会を渡す。未配信の証明は IPM の送出記録と停止結果で行う。
    for _ in 0..64 {
        unsafe { invoke(channel.backend, HypercallNumber::Yield, 0, 0, 0) };
    }
    #[cfg(feature = "system-process-ipc-disconnect")]
    if !super::domain_ipc::closed(channel.backend, channel.session, 1) {
        return false;
    }
    let child = Body::new(&[0x81]).reference(CHILD, channel.epoch());
    #[cfg(feature = "system-process-ipc-exit")]
    let ended = super::expect(channel, 3, CONTROL, TERMINATE, &child, [0, 2, 1]);
    #[cfg(not(feature = "system-process-ipc-exit"))]
    let ended = submit(channel, 3, CONTROL, TERMINATE, &child);
    let serial = if cfg!(feature = "system-process-ipc-disconnect") { 2 } else { 1 };
    ended && super::domain_ipc::closed(channel.backend, channel.session, serial)
        && report(b"IPM process control committed\n")
}

#[cfg(feature = "system-process-ipc-ended")]
fn stop_child(channel: Channel, _thread: &Body) -> bool {
    use crate::domain_hypercall::invoke;
    use mnu_abi::hypervisor::HypercallNumber;

    // 終了通知後は親からの終了要求が拒否され、未確定の受領票だけが残る。
    let turns = if cfg!(feature = "system-process-share") { 512 } else { 128 };
    for _ in 0..turns {
        unsafe { invoke(channel.backend, HypercallNumber::Yield, 0, 0, 0) };
    }
    #[cfg(feature = "system-process-share")]
    if !super::domain_ipc::restored() {
        return false;
    }
    let child = Body::new(&[0x81]).reference(CHILD, channel.epoch());
    super::expect(channel, 11, CONTROL, TERMINATE, &child, [0, 2, 1])
        && report(b"IPM process control committed\n")
}

#[cfg(all(feature = "system-process-control",
          not(any(feature = "system-process-ipc-cancel", feature = "system-process-ipc-ended"))))]
fn stop_child(channel: Channel, _thread: &Body) -> bool {
    const SUSPEND: &[u8] = b"::ea::core::execution_suspend";
    let child = Body::new(&[0x81]).reference(CHILD, channel.epoch());

    #[cfg(not(feature = "system-process-test"))]
    if !submit(channel, 3, CONTROL, SUSPEND, &child)
        || !submit(channel, 4, CONTROL, TERMINATE, &child)
    {
        return false;
    }

    #[cfg(feature = "system-process-test")]
    {
        use super::expect;
        const DENIED: [u8; 3] = [0, 2, 1];
        let parent = Body::new(&[0x81]).reference(1, 1);
        let stale = Body::new(&[0x81]).reference(CHILD, if channel.epoch() == 1 { 2 } else { 1 });

        // 自分自身や別世代を対象にできず、生成権限も停止には使えない。
        let bound = expect(channel, 11, CONTROL, SUSPEND, &parent, DENIED)
            && expect(channel, 12, CONTROL, TERMINATE, &stale, DENIED)
            && expect(channel, 13, CREATE, SUSPEND, &child, DENIED);
        let thread = Body::new(&[0x81]).reference(THREAD_ID, channel.epoch());
        let other = Body::new(&[0x81]).reference(THREAD_ID, if channel.epoch() == 1 { 2 } else { 1 });

        // スレッド指定で許可するのは、同じ起動世代の一時停止だけ。
        let scoped = bound && expect(channel, 14, CONTROL, SUSPEND, &other, DENIED)
            && expect(channel, 15, CONTROL, TERMINATE, &thread, DENIED);
        // 通信路とスレッドの世代が一致しても対象型を取り違えない。
        let connection = Body::new(&[0x81]).reference(21, channel.epoch());
        let stopped = scoped && expect(channel, 16, CONTROL, SUSPEND, &connection, DENIED)
            && submit(channel, 17, CONTROL, SUSPEND, &thread)
            && expect(channel, 18, CONTROL, SUSPEND, &child, DENIED)
            && expect(channel, 19, INITIAL_THREAD, THREAD, _thread, DENIED);
        let ended = stopped && submit(channel, 20, CONTROL, TERMINATE, &child)
            && expect(channel, 21, CONTROL, TERMINATE, &child, DENIED)
            && expect(channel, 22, INITIAL_THREAD, THREAD, _thread, DENIED);
        #[cfg(feature = "system-process-share")]
        if !super::domain_ipc::restored() {
            return false;
        }
        return ended && report(b"IPM process control committed\n");
    }
    #[cfg(not(feature = "system-process-test"))]
    report(b"IPM process control committed\n")
}
