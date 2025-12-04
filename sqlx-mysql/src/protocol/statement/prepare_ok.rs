// MySQL COM_STMT_PREPARE_OK packet decoder with compatibility for
// Doris/SelectDB, MariaDB and other MySQL-compatible servers that may
// omit the final `warnings` field (i.e. return 10 bytes instead of 12).
//
// https://dev.mysql.com/doc/internals/en/com-stmt-prepare-response.html#packet-COM_STMT_PREPARE_OK
//
// Standard MySQL layout (12 bytes):
//   0   [1]   status = 0x00
//   1   [4]   statement_id
//   5   [2]   num_columns
//   7   [2]   num_params
//   9   [1]   reserved
//   10  [2]   warning_count   <-- optional in some implementations
//
// Some servers legally omit the last 2 bytes (warning_count),
// returning a 10-byte packet. This decoder accepts >=10 bytes
// and defaults warnings=0 when absent.

use bytes::{Buf, Bytes};

use crate::error::Error;
use crate::io::ProtocolDecode;
use crate::protocol::Capabilities;

#[derive(Debug)]
pub(crate) struct PrepareOk {
    pub(crate) statement_id: u32,
    pub(crate) columns: u16,
    pub(crate) params: u16,
    #[allow(unused)]
    pub(crate) warnings: u16,
}

impl ProtocolDecode<'_, Capabilities> for PrepareOk {
    fn decode_with(buf: Bytes, _: Capabilities) -> Result<Self, Error> {
        // Minimum required bytes for all fixed fields *except* warnings.
        //
        // status(1) + statement_id(4) + columns(2) + params(2) + reserved(1) = 10
        const FIXED_SIZE: usize = 10;
        const FULL_SIZE: usize = 12; // includes warnings

        // Ensure at least the 10 fixed bytes exist.
        if buf.len() < FIXED_SIZE {
            return Err(err_protocol!(
                "PrepareOk expected at least {} bytes but got {} bytes",
                FIXED_SIZE,
                buf.len()
            ));
        }

        // Clone so we can consume fields sequentially.
        let mut s = buf.clone();

        // Byte 0: status
        let status = s.get_u8();
        if status != 0x00 {
            return Err(err_protocol!(
                "expected 0x00 (COM_STMT_PREPARE_OK) but found 0x{:02x}",
                status
            ));
        }

        // Byte 1..4: statement_id (u32 LE)
        let statement_id = s.get_u32_le();

        // Byte 5..6: num_columns (u16 LE)
        let columns = s.get_u16_le();

        // Byte 7..8: num_params (u16 LE)
        let params = s.get_u16_le();

        // Byte 9: reserved byte (string<1>)
        s.advance(1);

        // Byte 10..11: warnings (optional)
        let warnings = if buf.len() >= FULL_SIZE {
            s.get_u16_le()
        } else {
            0 // default when missing
        };

        Ok(Self {
            statement_id,
            columns,
            params,
            warnings,
        })
    }
}
