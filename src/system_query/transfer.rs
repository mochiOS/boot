use super::{exchange, report, Body, Channel};

const SCOPE: u8 = 11;
const AUTHORITY: u8 = 8;
const STOP: u8 = 10;

fn submit(channel: Channel, serial: u8, authority: u8, operation: &[u8], args: &Body) -> bool {
    let epoch = channel.epoch();
    let request = Body::new(&[0x8a]).reference(SCOPE, epoch)
        .append(&[serial, 0]);
    let request = if operation.len() < 24 {
        request.append(&[0x60 + operation.len() as u8])
    } else {
        request.append(&[0x78, operation.len() as u8])
    };
    let request = request.append(operation).append(&[1]).reference(1, 1)
        .reference(authority, epoch).append(&[0xf6]).reference(1, 1).append(args);
    let committed = Body::new(&[0x83, 0, 1, 0x86]).reference(SCOPE, epoch)
        .append(&[serial, 2, 1, 0, 0xf6]);
    let ack = Body::new(&[0x82]).reference(SCOPE, epoch).append(&[serial]);

    let sequence = serial * 2 - 1;
    exchange(channel, 1, sequence, &request, &committed)
        && exchange(channel, 7, sequence + 1, &ack, &[0x83, 0, 3, 0])
}

pub(super) fn run(channel: Channel) -> bool {
    // 一覧の先頭の割り当てだけを作り、解除の確定を待って領域全体を渡す。
    let map = Body::new(&[0x86]).reference(3, 1).reference(2, 1)
        .number(0x32000).number(0).number(4096).number(1);
    let unmap = Body::new(&[0x81]).reference(21, channel.epoch());
    let transfer = Body::new(&[0x82]).reference(2, 1).reference(4, 1);

    submit(channel, 1, AUTHORITY, b"::ea::core::memory_map", &map)
        && submit(channel, 2, STOP, b"::ea::core::memory_unmap", &unmap)
        && submit(channel, 3, AUTHORITY, b"::ea::core::memory_transfer", &transfer)
        && report(b"IPM memory transfer committed\n")
}
