//! Packet-level checks for the TCP stack facing the local application.
use super::*;
use smoltcp::wire::{
    IpProtocol, IpRepr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, TcpTimestampRepr,
};

fn encode(src: IpAddress, dst: IpAddress, segment: &TcpRepr<'_>) -> Bytes {
    let caps = ChecksumCapabilities::default();
    let ip = IpRepr::new(src, dst, IpProtocol::Tcp, segment.buffer_len(), 64);
    let mut packet = vec![0; ip.buffer_len()];
    ip.emit(&mut packet, &caps);
    segment.emit(
        &mut TcpPacket::new_unchecked(&mut packet[ip.header_len()..]),
        &src,
        &dst,
        &caps,
    );
    Bytes::from(packet)
}

fn decode(packet: &[u8], src: IpAddress, dst: IpAddress) -> TcpRepr<'_> {
    let offset = IpRepr::new(src, dst, IpProtocol::Tcp, 0, 64).header_len();
    let tcp = TcpPacket::new_checked(&packet[offset..]).unwrap();
    TcpRepr::parse(&tcp, &src, &dst, &ChecksumCapabilities::default()).unwrap()
}

fn check_negotiation(client: IpAddress, server: IpAddress, mtu: usize, offered: bool) {
    let mut device = PacketDevice::new(mtu);
    let mut config = InterfaceConfig::new(HardwareAddress::Ip);
    config.random_seed = DEFAULT_RANDOM_SEED;
    let now = Instant::from_millis(100);
    let mut iface = Interface::new(config, &mut device, now);
    iface.set_any_ip(true);
    let mut sockets = SocketSet::new(Vec::new());
    sockets.enable_tun_tcp_cache();
    let mut listeners = HashMap::new();
    let endpoint = IpEndpoint::new(server, 443);
    add_tcp_listener(&mut sockets, &mut listeners, endpoint, mtu);
    let handle = listeners[&endpoint].handle;
    let mss = mtu - IpRepr::new(client, server, IpProtocol::Tcp, 0, 64).header_len() - 20;
    let syn = TcpRepr {
        src_port: 49152,
        dst_port: endpoint.port,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(1000),
        ack_number: None,
        window_len: u16::MAX,
        window_scale: Some(3),
        max_seg_size: Some(mss as u16),
        sack_permitted: true,
        sack_ranges: [None; 3],
        timestamp: offered.then_some(TcpTimestampRepr::new(0x1234, 0)),
        payload: &[],
    };
    let packet = encode(client, server, &syn);
    assert_eq!(tcp_syn_destination(&packet), Some(endpoint));
    device.push_inbound(packet);
    iface.poll(now, &mut device, &mut sockets);
    let reply = device.pop_outbound().expect("SYN-ACK");
    let syn_ack = decode(&reply, server, client);
    assert_eq!(syn_ack.control, TcpControl::Syn);
    assert_eq!(syn_ack.ack_number, Some(syn.seq_number + 1));
    assert_eq!(syn_ack.max_seg_size, Some(mss as u16));
    assert_eq!(
        syn_ack.timestamp.map(|ts| ts.tsecr),
        offered.then_some(0x1234)
    );

    // The app has stopped reading. With zero credit no data may be sent
    // before the probe timer; reopening the window must release the queue.
    let mut ack = TcpRepr {
        control: TcpControl::None,
        seq_number: syn.seq_number + 1,
        ack_number: Some(syn_ack.seq_number + 1),
        max_seg_size: None,
        window_scale: None,
        window_len: 0,
        sack_permitted: false,
        timestamp: syn_ack
            .timestamp
            .map(|ts| TcpTimestampRepr::new(0x1238, ts.tsval)),
        ..syn
    };
    device.push_inbound(encode(client, server, &ack));
    iface.poll(now, &mut device, &mut sockets);

    let socket = sockets.get_mut::<tcp::Socket>(handle);
    assert_eq!(socket.state(), tcp::State::Established);
    grow_tcp_send_buffer(socket);
    let data: Vec<_> = (0..mtu * 2).map(|i| i as u8).collect();
    assert_eq!(socket.send_slice(&data).unwrap(), data.len());
    iface.poll(now, &mut device, &mut sockets);
    while let Some(packet) = device.pop_outbound() {
        assert!(decode(&packet, server, client).payload.is_empty());
    }

    ack.window_len = u16::MAX;
    ack.timestamp = syn_ack
        .timestamp
        .map(|ts| TcpTimestampRepr::new(0x1240, ts.tsval));
    device.push_inbound(encode(client, server, &ack));
    iface.poll(now, &mut device, &mut sockets);
    let mut received = Vec::new();
    let mut previous = syn_ack.timestamp;
    while let Some(packet) = device.pop_outbound() {
        assert!(packet.len() <= mtu);
        let segment = decode(&packet, server, client);
        assert_eq!(
            segment.timestamp.map(|ts| ts.tsecr),
            offered.then_some(0x1240)
        );
        if let (Some(last), Some(ts)) = (previous, segment.timestamp) {
            assert!(ts.tsval.wrapping_sub(last.tsval) < 1 << 31);
        }
        previous = segment.timestamp;
        if received.is_empty() && !segment.payload.is_empty() {
            assert_eq!(segment.payload.len(), mss - if offered { 12 } else { 0 });
        }
        received.extend_from_slice(segment.payload);
    }
    assert_eq!(received.len(), data.len());
    assert_eq!(received, data);

    ack.ack_number = Some(syn_ack.seq_number + 1 + data.len());
    ack.timestamp = previous.map(|ts| TcpTimestampRepr::new(0x1250, ts.tsval));
    device.push_inbound(encode(client, server, &ack));
    iface.poll(now, &mut device, &mut sockets);
    sockets.get_mut::<tcp::Socket>(handle).close();
    iface.poll(now, &mut device, &mut sockets);
    let packet = device.pop_outbound().expect("FIN");
    let fin = decode(&packet, server, client);
    assert_eq!(fin.control, TcpControl::Fin);
    assert_eq!(fin.timestamp.map(|ts| ts.tsecr), offered.then_some(0x1250));
}

#[test]
fn tun_tcp_timestamps_follow_ipv4_syn_and_fit_mtu() {
    for offered in [false, true] {
        check_negotiation(
            IpAddress::Ipv4(Ipv4Addr::new(10, 10, 0, 2)),
            IpAddress::Ipv4(Ipv4Addr::new(203, 0, 113, 7)),
            1500,
            offered,
        );
    }
}

#[test]
fn tun_tcp_timestamps_follow_ipv6_syn_and_fit_mtu() {
    for offered in [false, true] {
        check_negotiation(
            IpAddress::Ipv6("fd00::2".parse().unwrap()),
            IpAddress::Ipv6("2001:db8::7".parse().unwrap()),
            1280,
            offered,
        );
    }
}

#[test]
fn tun_tcp_cached_port_rechecks_tuples_and_wakes_idle_sockets() {
    let mut device = PacketDevice::new(1500);
    let now = Instant::from_millis(100);
    let mut iface = Interface::new(InterfaceConfig::new(HardwareAddress::Ip), &mut device, now);
    iface.set_any_ip(true);
    let mut sockets = SocketSet::new(Vec::new());
    sockets.enable_tun_tcp_cache();
    let mut listeners = HashMap::new();
    let client = IpAddress::Ipv4(Ipv4Addr::new(10, 0, 0, 2));
    let mut connect = |sockets: &mut SocketSet<'static>, last: u8| {
        let server = IpAddress::Ipv4(Ipv4Addr::new(203, 0, 113, last));
        let target = IpEndpoint::new(server, 443);
        add_tcp_listener(sockets, &mut listeners, target, 1500);
        let handle = listeners[&target].handle;
        let mut segment = TcpRepr {
            src_port: 48001,
            dst_port: 443,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(500),
            ack_number: None,
            window_len: u16::MAX,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None; 3],
            timestamp: None,
            payload: &[],
        };
        device.push_inbound(encode(client, server, &segment));
        iface.poll(now, &mut device, sockets);
        let reply = device.pop_outbound().expect("SYN-ACK");
        let syn_ack = decode(&reply, server, client);
        assert_eq!(syn_ack.control, TcpControl::Syn);
        segment.control = TcpControl::None;
        segment.ack_number = Some(syn_ack.seq_number + 1);
        segment.seq_number += 1;
        device.push_inbound(encode(client, server, &segment));
        iface.poll(now, &mut device, sockets);
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::Established
        );
        (handle, server, segment)
    };
    // Same local port and different destinations are legal. Reuse a
    // previously cached slot for an unrelated connection as well.
    let first = connect(&mut sockets, 10);
    let old = connect(&mut sockets, 11);
    sockets.remove(old.0);
    let second = connect(&mut sockets, 12);
    assert_eq!(old.0, second.0);
    // Prime the hint with a third connection, then recycle its slot as
    // a listener for the first endpoint. A duplicate SYN must never open
    // a second bridge for the first connection.
    let spare = connect(&mut sockets, 13);
    assert_eq!(iface.poll_at(now, &sockets), None);
    assert!(sockets.next_active_handle(&mut 0).is_none());
    sockets.remove(spare.0);
    let target = IpEndpoint::new(first.1, 443);
    add_tcp_listener(&mut sockets, &mut listeners, target, 1500);
    assert_eq!(listeners[&target].handle, spare.0);
    let repeated = TcpRepr {
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(500),
        ack_number: None,
        ..first.2
    };
    device.push_inbound(encode(client, first.1, &repeated));
    iface.poll(now, &mut device, &mut sockets);
    assert!(sockets.get::<tcp::Socket>(spare.0).is_listening());
    while device.pop_outbound().is_some() {}
    for (i, (handle, server, mut packet)) in [first, second].into_iter().enumerate() {
        let body = [i as u8; 42];
        packet.payload = &body;
        device.push_inbound(encode(client, server, &packet));
        iface.poll(now, &mut device, &mut sockets);
        // A blocked writer may have no further incoming packets.
        // Even after the delayed ACK, unread data keeps the slot ready.
        let mut cursor = 0;
        assert!(
            std::iter::from_fn(|| sockets.next_active_handle(&mut cursor))
                .any(|active| active == handle)
        );
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        let mut read = [0; 42];
        assert_eq!(socket.recv_slice(&mut read), Ok(42));
        assert_eq!(read, body);
        grow_tcp_send_buffer(socket);
        assert_eq!(socket.send_slice(&read), Ok(42));
        iface.poll(now, &mut device, &mut sockets);
        let sent = device.pop_outbound().expect("download on a woken socket");
        assert_eq!(decode(&sent, server, client).payload, body);
    }
    // Outstanding sends must retain their retransmission timer.
    let due = iface
        .poll_at(now, &sockets)
        .expect("pending retransmission");
    iface.poll(due, &mut device, &mut sockets);
    assert!(device.pop_outbound().is_some());
}

#[test]
fn tun_ready_index_crosses_empty_words_and_reuses_vacant_slots() {
    let mut sockets = SocketSet::new(Vec::new());
    let make = || {
        tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 128]),
            tcp::SocketBuffer::new(vec![0; 128]),
        )
    };
    let slots: Vec<_> = (0..196).map(|_| sockets.add(make())).collect();
    sockets.enable_tun_tcp_cache();
    for (i, &h) in slots.iter().enumerate() {
        if !matches!(i, 63 | 64 | 193) {
            sockets.remove(h);
        }
    }
    for _ in 0..2 {
        let mut offset = 0;
        for i in [63, 64, 193] {
            assert_eq!(sockets.next_active_handle(&mut offset), Some(slots[i]));
        }
        assert_eq!(sockets.next_active_handle(&mut offset), None);
        // Iteration invalidates the cache, but holes are never delivered.
        assert_eq!(sockets.iter_mut().count(), 3);
    }
    assert_eq!(sockets.add(make()), slots[0]);
    assert_eq!(sockets.next_active_handle(&mut 0), Some(slots[0]));
}
