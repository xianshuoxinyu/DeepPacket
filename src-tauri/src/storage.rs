use rusqlite::{Connection, params};
use serde::Serialize;
use std::sync::Mutex;

use crate::capture::Packet;

#[derive(Debug, Clone, Serialize)]
pub struct SessionRecord {
    pub id: i64,
    pub name: String,
    pub packet_count: i64,
    pub total_bytes: i64,
    pub created_at: String,
}

pub struct Storage {
    conn: Mutex<Connection>,
}

impl Storage {
    pub fn new(db_path: &str) -> Result<Self, String> {
        let conn = Connection::open(db_path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                packet_count INTEGER NOT NULL DEFAULT 0,
                total_bytes INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER NOT NULL,
                pkt_id INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                src TEXT NOT NULL,
                dst TEXT NOT NULL,
                src_port INTEGER NOT NULL DEFAULT 0,
                dst_port INTEGER NOT NULL DEFAULT 0,
                protocol TEXT NOT NULL,
                length INTEGER NOT NULL,
                info TEXT NOT NULL DEFAULT '',
                payload_preview TEXT NOT NULL DEFAULT '',
                tcp_seq INTEGER NOT NULL DEFAULT 0,
                tcp_ack INTEGER NOT NULL DEFAULT 0,
                tcp_flags INTEGER NOT NULL DEFAULT 0,
                tcp_payload_len INTEGER NOT NULL DEFAULT 0,
                ts_epoch_micros INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (session_id) REFERENCES sessions(id)
            );
            CREATE INDEX IF NOT EXISTS idx_packets_session ON packets(session_id);
            CREATE INDEX IF NOT EXISTS idx_packets_src ON packets(src);
            CREATE INDEX IF NOT EXISTS idx_packets_dst ON packets(dst);"
        ).map_err(|e| e.to_string())?;

        // ── 数据库迁移：为旧表添加新列（如果不存在）──
        Self::migrate(&conn)?;

        Ok(Self { conn: Mutex::new(conn) })
    }

    /// 检查并添加缺失的列（兼容旧版本数据库）
    fn migrate(conn: &Connection) -> Result<(), String> {
        // 获取 packets 表的列信息
        let mut stmt = conn.prepare("PRAGMA table_info(packets)").map_err(|e| e.to_string())?;
        let column_names: std::collections::HashSet<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| e.to_string())?
            .filter_map(|r| r.ok())
            .collect();
        drop(stmt);

        let new_columns = [
            ("src_port",         "INTEGER NOT NULL DEFAULT 0"),
            ("dst_port",         "INTEGER NOT NULL DEFAULT 0"),
            ("tcp_seq",          "INTEGER NOT NULL DEFAULT 0"),
            ("tcp_ack",          "INTEGER NOT NULL DEFAULT 0"),
            ("tcp_flags",        "INTEGER NOT NULL DEFAULT 0"),
            ("tcp_payload_len",  "INTEGER NOT NULL DEFAULT 0"),
            ("ts_epoch_micros",  "INTEGER NOT NULL DEFAULT 0"),
            ("interface",        "TEXT NOT NULL DEFAULT ''"),
        ];

        for (col_name, col_def) in &new_columns {
            if !column_names.contains(*col_name) {
                let sql = format!("ALTER TABLE packets ADD COLUMN {} {}", col_name, col_def);
                conn.execute(&sql, []).map_err(|e| format!("迁移失败 ({}): {}", col_name, e))?;
                log::info!("数据库迁移: 添加列 {}", col_name);
            }
        }

        Ok(())
    }

    /// 创建一个新会话并保存一批数据包（使用事务批量写入）
    pub fn save_session(&self, name: &str, packets: &[Packet]) -> Result<i64, String> {
        let mut conn = self.conn.lock().map_err(|e| e.to_string())?;
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let total_bytes: i64 = packets.iter().map(|p| p.length as i64).sum();

        // 开启事务
        let tx = conn.transaction().map_err(|e| e.to_string())?;

        tx.execute(
            "INSERT INTO sessions (name, packet_count, total_bytes, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![name, packets.len() as i64, total_bytes, now],
        ).map_err(|e| e.to_string())?;

        let session_id = tx.last_insert_rowid();

        // 批量 INSERT（事务内，性能大幅提升）
        {
            let mut stmt = tx.prepare(
                "INSERT INTO packets (session_id, pkt_id, timestamp, src, dst, src_port, dst_port,
                    protocol, length, info, payload_preview, tcp_seq, tcp_ack, tcp_flags, tcp_payload_len, ts_epoch_micros, interface)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)"
            ).map_err(|e| e.to_string())?;

            for pkt in packets {
                stmt.execute(params![
                    session_id, pkt.id as i64, pkt.timestamp, pkt.src, pkt.dst,
                    pkt.src_port as i64, pkt.dst_port as i64,
                    pkt.protocol, pkt.length as i64, pkt.info, pkt.payload_preview,
                    pkt.tcp_seq as i64, pkt.tcp_ack as i64, pkt.tcp_flags as i64, pkt.tcp_payload_len as i64,
                    pkt.ts_epoch_micros as i64, pkt.interface,
                ]).map_err(|e| e.to_string())?;
            }
        }

        tx.commit().map_err(|e| e.to_string())?;

        Ok(session_id)
    }

    /// 列出所有会话
    pub fn list_sessions(&self) -> Result<Vec<SessionRecord>, String> {
        let conn = self.conn.lock().map_err(|e| e.to_string())?;
        let mut stmt = conn.prepare(
            "SELECT id, name, packet_count, total_bytes, created_at FROM sessions ORDER BY id DESC LIMIT 50"
        ).map_err(|e| e.to_string())?;

        let records = stmt.query_map([], |row| {
            Ok(SessionRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                packet_count: row.get(2)?,
                total_bytes: row.get(3)?,
                created_at: row.get(4)?,
            })
        }).map_err(|e| e.to_string())?
        .filter_map(|r| r.ok())
        .collect();

        Ok(records)
    }

    /// 查询某次会话的所有数据包
    pub fn get_session_packets(&self, session_id: i64) -> Result<Vec<Packet>, String> {
        let conn = self.conn.lock().map_err(|e| e.to_string())?;
        let mut stmt = conn.prepare(
            "SELECT pkt_id, timestamp, src, dst, src_port, dst_port, protocol, length, info, payload_preview,
                    tcp_seq, tcp_ack, tcp_flags, tcp_payload_len, ts_epoch_micros, interface
             FROM packets WHERE session_id = ?1 ORDER BY pkt_id ASC"
        ).map_err(|e| e.to_string())?;

        let packets = stmt.query_map(params![session_id], |row| {
            Ok(Packet {
                id: row.get::<_, i64>(0)? as u64,
                timestamp: row.get(1)?,
                src: row.get(2)?,
                dst: row.get(3)?,
                src_port: row.get::<_, i64>(4)? as u16,
                dst_port: row.get::<_, i64>(5)? as u16,
                protocol: row.get(6)?,
                length: row.get::<_, i64>(7)? as u32,
                info: row.get(8)?,
                payload_preview: row.get(9)?,
                raw_bytes: vec![],
                tcp_seq: row.get::<_, i64>(10)? as u32,
                tcp_ack: row.get::<_, i64>(11)? as u32,
                tcp_flags: row.get::<_, i64>(12)? as u8,
                tcp_payload_len: row.get::<_, i64>(13)? as u32,
                ts_epoch_micros: row.get::<_, i64>(14)? as u64,
                interface: row.get::<_, String>(15).unwrap_or_default(),
            })
        }).map_err(|e| e.to_string())?
        .filter_map(|r| r.ok())
        .collect();

        Ok(packets)
    }

    /// 删除会话
    pub fn delete_session(&self, session_id: i64) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM packets WHERE session_id = ?1", params![session_id])
            .map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM sessions WHERE id = ?1", params![session_id])
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

// ════════════════════════════════════════
// IP 地理位置（用内置 GeoLite2 数据或回退）
// ════════════════════════════════════════

use std::net::IpAddr;
use std::str::FromStr;

pub struct GeoIp {
    reader: Option<maxminddb::Reader<Vec<u8>>>,
}

impl GeoIp {
    pub fn new(db_path: &str) -> Self {
        let reader = std::fs::read(db_path).ok()
            .and_then(|data| maxminddb::Reader::from_source(data).ok());
        Self { reader }
    }

    /// 查询 IP 地理位置，返回 "国家,城市" 格式
    pub fn lookup(&self, ip: &str) -> String {
        let addr = match IpAddr::from_str(ip) {
            Ok(a) => a,
            Err(_) => return String::new(),
        };

        // 内网判断不依赖 GeoLite2 数据库
        if addr.is_loopback() {
            return "内网".into();
        }
        match addr {
            IpAddr::V4(v4) => {
                if v4.is_private() || v4.is_link_local() {
                    return "内网".into();
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() || v6.is_unicast_link_local() {
                    return "内网".into();
                }
            }
        }

        let reader = match &self.reader {
            Some(r) => r,
            None => return String::new(),
        };

        match reader.lookup::<maxminddb::geoip2::City>(addr) {
            Ok(city) => {
                let country_code = city.country.as_ref().and_then(|c| c.iso_code).unwrap_or("");
                let country = city.country
                    .and_then(|c| c.names)
                    .and_then(|n| n.get("zh-CN").cloned())
                    .unwrap_or_else(|| country_code);
                let city_name = city.city
                    .and_then(|c| c.names)
                    .and_then(|n| n.get("zh-CN").cloned())
                    .unwrap_or("");
                if !city_name.is_empty() {
                    format!("{},{}", country, city_name)
                } else {
                    country.to_string()
                }
            }
            Err(_) => String::new(),
        }
    }
}

// ════════════════════════════════════════
// 单元测试
// ════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::Packet;

    fn make_test_packets() -> Vec<Packet> {
        (0..5).map(|i| Packet {
            id: i,
            timestamp: format!("00:00:0{}.000", i),
            src: format!("192.168.1.{}", i + 1),
            dst: "10.0.0.1".into(),
            src_port: 4000 + i as u16,
            dst_port: 80,
            protocol: "TCP".into(),
            length: 64 + (i as u32) * 10,
            info: format!(":{} → :80", 4000 + i),
            payload_preview: String::new(),
            raw_bytes: vec![],
            tcp_seq: 1000 + i as u32 * 100,
            tcp_ack: 2000 + i as u32 * 50,
            tcp_flags: if i == 0 { 0x02 } else { 0x10 },  // SYN then ACK
            tcp_payload_len: if i > 0 { 512 } else { 0 },
            ts_epoch_micros: 1700000000000000 + i as u64 * 1000000,  // 1s per packet
            interface: String::new(),
        }).collect()
    }

    #[test]
    fn test_sqlite_save_and_query() {
        let db = Storage::new(":memory:").unwrap();
        let pkts = make_test_packets();
        let session_id = db.save_session("测试会话", &pkts).unwrap();
        assert!(session_id > 0);

        let sessions = db.list_sessions().unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].packet_count, 5);

        let loaded = db.get_session_packets(session_id).unwrap();
        assert_eq!(loaded.len(), 5);
        assert_eq!(loaded[0].src, "192.168.1.1");
        // 验证端口和 TCP 字段正确保存和加载
        assert_eq!(loaded[0].src_port, 4000);
        assert_eq!(loaded[0].dst_port, 80);
        assert_eq!(loaded[0].tcp_seq, 1000);
        assert_eq!(loaded[0].tcp_ack, 2000);
        assert_eq!(loaded[0].tcp_flags, 0x02);  // SYN
        assert_eq!(loaded[1].tcp_flags, 0x10);  // ACK
        assert_eq!(loaded[1].tcp_payload_len, 512);
    }

    #[test]
    fn test_sqlite_delete() {
        let db = Storage::new(":memory:").unwrap();
        let pkts = make_test_packets();
        let sid = db.save_session("del", &pkts).unwrap();
        db.delete_session(sid).unwrap();
        assert!(db.get_session_packets(sid).unwrap().is_empty());
    }

    #[test]
    fn test_geo_lookup_private() {
        let geo = GeoIp::new(""); // 无数据库文件
        assert_eq!(geo.lookup("127.0.0.1"), "内网");
        assert_eq!(geo.lookup("192.168.1.1"), "内网");
        assert_eq!(geo.lookup("10.0.0.1"), "内网");
    }

    #[test]
    fn test_packet_parse_header() {
        // 构造一个最小 IPv4/TCP 包
        let mut raw = vec![0u8; 54];
        raw[12] = 0x08; raw[13] = 0x00; // Ethernet type IPv4
        raw[14] = 0x45; // IPv4 version/ihl
        raw[23] = 6;    // TCP
        raw[26] = 192; raw[27] = 168; raw[28] = 1; raw[29] = 1; // src
        raw[30] = 10; raw[31] = 0; raw[32] = 0; raw[33] = 1; // dst

        let (src, dst, proto) = crate::capture::CaptureSession::test_parse_header(&raw);
        assert_eq!(src, "192.168.1.1");
        assert_eq!(dst, "10.0.0.1");
        assert_eq!(proto, "TCP");
    }
}
