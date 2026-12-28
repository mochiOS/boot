use super::{report, Body, Channel};
#[cfg(feature = "system-transfer")]
use super::submit;
#[cfg(feature = "system-allocate-test")]
use super::expect;

#[cfg(any(
    all(feature = "system-transfer", feature = "system-allocate"),
    not(any(feature = "system-transfer", feature = "system-allocate"))
))]
compile_error!("固定領域の操作は確保または移転のどちらか一つを指定してください");

const AUTHORITY: u8 = 8;
#[cfg(not(feature = "system-allocate"))]
const STOP: u8 = 10;

#[cfg(feature = "system-allocate")]
const ALLOCATE: &[u8] = b"::ea::core::memory_allocate";

#[cfg(feature = "system-allocate")]
fn allocate(channel: Channel, serial: u8, args: &Body) -> bool {
    let region = Body::new(&[]).reference(13, channel.epoch());
    super::expect_value(channel, serial, AUTHORITY, ALLOCATE, args, [2, 1, 0], &region)
}

#[cfg(feature = "system-allocate")]
pub(super) fn run(channel: Channel) -> bool {
    // 所有者、資源世代、開始位置、全長、専有指定を一つの要求に固定する。
    let args = Body::new(&[0x85]).reference(1, 1).reference(1, 1)
        .number(0).number(3 * 4096).append(&[0xf5]);

    #[cfg(feature = "system-allocate-test")]
    if !verify_limits(channel, &args) {
        return false;
    }

    #[cfg(not(feature = "system-allocate-test"))]
    if !allocate(channel, 1, &args) {
        return false;
    }

    report(b"IPM memory allocation committed\n")
}

#[cfg(feature = "system-allocate-test")]
fn verify_limits(channel: Channel, valid: &Body) -> bool {
    const DENIED: [u8; 3] = [0, 2, 1];

    // 所有者、資源世代、範囲、専有指定を個別に変更しても発行枠を消費しない。
    let cases = [
        (4, 1, 0, 12288, 0xf5),
        (1, 2, 0, 12288, 0xf5),
        (1, 1, 4096, 12288, 0xf5),
        (1, 1, 0, 16384, 0xf5),
        (1, 1, 0, 12288, 0xf4),
    ];
    for (index, (owner, generation, start, length, exclusive)) in cases.into_iter().enumerate() {
        let args = Body::new(&[0x85]).reference(owner, 1).reference(1, generation)
            .number(start).number(length).append(&[exclusive]);
        if !expect(channel, index as u8 + 1, AUTHORITY, ALLOCATE, &args, DENIED) {
            return false;
        }
    }

    // 応答を回収した後も、新しい通番で同じ予約を取得できない。
    allocate(channel, 6, valid)
        && expect(channel, 7, AUTHORITY, ALLOCATE, valid, DENIED)
        && report(b"IPM allocation limits verified\n")
}

#[cfg(not(feature = "system-allocate"))]
pub(super) fn run(channel: Channel) -> bool {
    // 一覧の先頭の割り当てだけを作り、解除の確定を待って領域全体を渡す。
    let map = Body::new(&[0x86]).reference(3, 1).reference(2, 1)
        .number(0x32000).number(0).number(4096).number(1);
    let mapping = Body::new(&[]).reference(21, channel.epoch());
    let unmap = Body::new(&[0x81]).append(&mapping);
    let transfer = Body::new(&[0x82]).reference(2, 1).reference(4, 1);

    // IPM が確認した割り当ての番号と世代が一致した場合だけ、同じ参照で解除を申請する。
    super::expect_value(channel, 1, AUTHORITY, b"::ea::core::memory_map", &map, [2, 1, 0], &mapping)
        && submit(channel, 2, STOP, b"::ea::core::memory_unmap", &unmap)
        && submit(channel, 3, AUTHORITY, b"::ea::core::memory_transfer", &transfer)
        && report(b"IPM memory transfer committed\n")
}
