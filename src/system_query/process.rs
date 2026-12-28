use super::{report, submit, Body, Channel};

const PROCESS: &[u8] = b"::ea::core::process_create";
const THREAD: &[u8] = b"::ea::core::thread_create";
const CREATE: u8 = 14;
const INITIAL_THREAD: u8 = 17;

pub(super) fn run(channel: Channel) -> bool {
    // 親、署名済みの VM 構成、初期コード。アプリの保存領域には触れない。
    let process = Body::new(&[0x83]).reference(1, 1).reference(3, 1).reference(15, 1);
    let thread = Body::new(&[0x83]).reference(13, 1).number(0x10000).reference(18, 1);

    #[cfg(feature = "system-process-test")]
    if !check_limits(channel, &process, &thread) {
        return false;
    }
    #[cfg(not(feature = "system-process-test"))]
    if !submit(channel, 1, CREATE, PROCESS, &process)
        || !submit(channel, 2, INITIAL_THREAD, THREAD, &thread)
    {
        return false;
    }

    report(b"IPM initial thread committed\n")
}

#[cfg(feature = "system-process-test")]
fn check_limits(channel: Channel, process: &Body, thread: &Body) -> bool {
    use super::expect;
    const DENIED: [u8; 3] = [0, 2, 1];

    let other = Body::new(&[0x83]).reference(1, 1).reference(6, 1).reference(15, 1);
    let stale = Body::new(&[0x83]).reference(1, 1).reference(3, 1).reference(15, 2);
    let entry = Body::new(&[0x83]).reference(13, 1).number(0x10010).reference(18, 1);
    let stack = Body::new(&[0x83]).reference(13, 1).number(0x10000).reference(18, 2);

    // 生成前の実行と、別の構成・コードに対する生成を許可しない。
    if !expect(channel, 1, INITIAL_THREAD, THREAD, thread, DENIED)
        || !expect(channel, 2, CREATE, PROCESS, &other, DENIED)
        || !expect(channel, 3, CREATE, PROCESS, &stale, DENIED)
        || !submit(channel, 4, CREATE, PROCESS, process)
    {
        return false;
    }

    // 生成資格の使い回しと、署名された初期状態の差し替えを拒否する。
    expect(channel, 5, CREATE, PROCESS, process, DENIED)
        && expect(channel, 6, CREATE, THREAD, thread, DENIED)
        && expect(channel, 7, INITIAL_THREAD, THREAD, &entry, DENIED)
        && expect(channel, 8, INITIAL_THREAD, THREAD, &stack, DENIED)
        && submit(channel, 9, INITIAL_THREAD, THREAD, thread)
        && expect(channel, 10, INITIAL_THREAD, THREAD, thread, DENIED)
        && report(b"IPM process limits verified\n")
}
