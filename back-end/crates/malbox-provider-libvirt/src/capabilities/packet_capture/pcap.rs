//! Copy classic pcap from `tcpdump -w -`, committing only whole records.

use std::io;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter,
};

pub(super) const HEADER_BYTES: u64 = 24;
const RECORD_BYTES: u64 = 16;

/// Returns the number of bytes written and whether the limit stopped capture.
pub(super) async fn save(
    input: impl AsyncRead + Unpin,
    output: impl AsyncWrite + Unpin,
    max_bytes: u64,
) -> io::Result<(u64, bool)> {
    // Limit read-ahead too. No writes or allocations depend on the amount by
    // which the stream might exceed the configured size.
    let mut input = BufReader::new(input.take(max_bytes));
    let mut output = BufWriter::with_capacity(64 * 1024, output);
    let mut header = [0; 24];
    input.read_exact(&mut header).await?;
    // Microsecond and nanosecond files have the same record layout.
    let decode = match &header[..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => u32::from_le_bytes,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => u32::from_be_bytes,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid pcap magic",
            ));
        }
    };
    output.write_all(&header).await?;
    let mut bytes = HEADER_BYTES;
    let mut record = [0; 16];
    let mut packet = Vec::new();
    let truncated = loop {
        if max_bytes - bytes < RECORD_BYTES {
            break true;
        }
        if input.fill_buf().await?.is_empty() {
            break false;
        }
        input.read_exact(&mut record).await?;
        let captured = decode(record[8..12].try_into().expect("four-byte captured length"));
        let size = RECORD_BYTES + u64::from(captured);
        if size > max_bytes - bytes {
            break true;
        }
        // Read the complete payload before committing its header. A short
        // record at EOF is a stream error, not a size-limited capture.
        let len = usize::try_from(captured).expect("u32 fits usize on libvirt hosts");
        if packet.len() < len {
            packet.resize(len, 0);
        }
        input.read_exact(&mut packet[..len]).await?;
        output.write_all(&record).await?;
        output.write_all(&packet[..len]).await?;
        bytes += size;
    };
    output.flush().await?;
    Ok((bytes, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn big_endian_nanosecond_capture_keeps_only_whole_packets() {
        let mut input = vec![0; 24];
        input[..4].copy_from_slice(&[0xa1, 0xb2, 0x3c, 0x4d]);
        let mut record = [0; 16];
        record[8..12].copy_from_slice(&4_u32.to_be_bytes());
        for packet in [b"abcd", b"efgh"] {
            input.extend(record);
            input.extend(packet);
        }
        for limit in [44, 49, 60, 63] {
            let mut out = Vec::new();
            assert_eq!(
                save(input.as_slice(), &mut out, limit).await.unwrap(),
                (44, true)
            );
            assert_eq!(out, &input[..44]);
        }
        let mut out = Vec::new();
        assert_eq!(
            save(input.as_slice(), &mut out, 100).await.unwrap(),
            (64, false)
        );
        assert_eq!(out, input);
    }

    #[tokio::test]
    async fn partial_header_or_payload_is_not_reported_as_a_capture() {
        let mut input = [0; 44];
        input[..4].copy_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]);
        input[32] = 4;
        for len in [0, 23, 25, 39, 43] {
            let err = save(&input[..len], tokio::io::sink(), 100)
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof, "length {len}");
        }
    }
}
