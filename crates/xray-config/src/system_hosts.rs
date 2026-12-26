//! Import the system hosts snapshot with Xray's line and address ordering.
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, BufRead, BufReader, Read},
    net::IpAddr,
    path::PathBuf,
};

pub fn read_system_hosts() -> io::Result<BTreeMap<String, Vec<IpAddr>>> {
    #[cfg(windows)]
    let path = PathBuf::from(
        std::env::var_os("SystemRoot")
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "SystemRoot is missing"))?,
    )
    .join(r"System32\drivers\etc\hosts");
    #[cfg(not(windows))]
    let path = PathBuf::from("/etc/hosts");
    parse_hosts(BufReader::new(File::open(path)?))
}

fn parse_hosts(mut reader: impl BufRead) -> io::Result<BTreeMap<String, Vec<IpAddr>>> {
    let mut hosts = BTreeMap::<String, Vec<IpAddr>>::new();
    let mut line = Vec::new();
    // Go's bufio.Scanner bounds individual lines to 64 KiB.
    const LIMIT: u64 = 65536;
    loop {
        line.clear();
        let size = reader.by_ref().take(LIMIT).read_until(b'\n', &mut line)?;
        if size == 0 {
            break;
        }
        if size as u64 == LIMIT && !line.ends_with(b"\n") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "system hosts line too long",
            ));
        }
        let text = String::from_utf8_lossy(&line);
        let mut fields = text
            .split('#')
            .next()
            .unwrap_or_default()
            .split_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        let address = address
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .unwrap_or(address);
        let Ok(ip) = address.parse::<IpAddr>() else {
            continue;
        };
        for name in fields {
            let name = name.strip_suffix('.').unwrap_or(name).to_lowercase();
            hosts.entry(name).or_default().push(ip.to_canonical());
        }
    }
    Ok(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn groups_aliases_and_preserves_address_order() {
        let input=b"# header\n192.0.2.1 Test. Alias#comment\r\n::1 TEST\ninvalid ignored\n::ffff:192.0.2.1 test\n";
        let entries = parse_hosts(&input[..]).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries["test"]
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["192.0.2.1", "::1", "192.0.2.1"]
        );
        assert_eq!(entries["alias"], entries["test"][..1]);
        assert!(parse_hosts(&vec![b'a'; 65536][..]).is_err());
    }
}
