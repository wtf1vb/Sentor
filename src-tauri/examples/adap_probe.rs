// Пробник системных API trafsys: запускается БЕЗ прав администратора
// (cargo run --example adap_probe). Проверяет: список адаптеров GetIfTable2
// (тип, признак «железа», живость счётчиков InOctets/OutOctets), разбор
// TCP-таблицы IPv4/IPv6 с PID, имена процессов через Toolhelp.
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetIfTable2, MIB_IF_TABLE2, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

fn ws16(s: &[u16]) -> String {
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    String::from_utf16_lossy(&s[..end])
}

fn pids() -> HashMap<u32, String> {
    let mut m = HashMap::new();
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return m;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(h, &mut e) != 0 {
            loop {
                m.insert(e.th32ProcessID, ws16(&e.szExeFile));
                if Process32NextW(h, &mut e) == 0 {
                    break;
                }
            }
        }
        CloseHandle(h);
    }
    m
}

fn adapters() -> Vec<(u32, String, u32, i32, u8, u64, u64)> {
    let mut out = Vec::new();
    unsafe {
        let mut tbl: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        let rc = GetIfTable2(&mut tbl);
        if rc != 0 || tbl.is_null() {
            println!("GetIfTable2 rc={}", rc);
            return out;
        }
        let n = (*tbl).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*tbl).Table.as_ptr(), n);
        for r in rows {
            out.push((
                r.InterfaceIndex,
                ws16(&r.Alias),
                r.Type,
                r.OperStatus,
                r.InterfaceAndOperStatusFlags._bitfield,
                r.InOctets,
                r.OutOctets,
            ));
        }
        FreeMibTable(tbl as *const _);
    }
    out
}

#[derive(Hash, PartialEq, Eq, Clone)]
struct K {
    pid: u32,
    rip: IpAddr,
    rport: u16,
    lport: u16,
}

fn tcp() -> HashMap<K, u32> {
    let mut out = HashMap::new();
    unsafe {
        let mut sz: u32 = 0;
        GetExtendedTcpTable(std::ptr::null_mut(), &mut sz, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0);
        if sz > 0 {
            let mut buf = vec![0u8; sz as usize + 4096];
            let mut sz2 = buf.len() as u32;
            let rc = GetExtendedTcpTable(buf.as_mut_ptr() as *mut _, &mut sz2, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0);
            if rc == 0 {
                let tbl = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
                let n = (*tbl).dwNumEntries as usize;
                println!("TCP4 строк: {}", n);
                let base = (*tbl).table.as_ptr();
                for i in 0..n {
                    let r = &*base.add(i);
                    out.insert(
                        K {
                            pid: r.dwOwningPid,
                            rip: IpAddr::V4(Ipv4Addr::from(u32::from_be(r.dwRemoteAddr))),
                            rport: u16::from_be((r.dwRemotePort & 0xFFFF) as u16),
                            lport: u16::from_be((r.dwLocalPort & 0xFFFF) as u16),
                        },
                        r.dwState,
                    );
                }
            } else {
                println!("TCP4 rc={}", rc);
            }
        }
        let mut sz6: u32 = 0;
        GetExtendedTcpTable(std::ptr::null_mut(), &mut sz6, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
        if sz6 > 0 {
            let mut buf = vec![0u8; sz6 as usize + 4096];
            let mut sz2 = buf.len() as u32;
            let rc = GetExtendedTcpTable(buf.as_mut_ptr() as *mut _, &mut sz2, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
            if rc == 0 {
                let tbl = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
                let n = (*tbl).dwNumEntries as usize;
                println!("TCP6 строк: {}", n);
                let base = (*tbl).table.as_ptr();
                for i in 0..n {
                    let r = &*base.add(i);
                    out.insert(
                        K {
                            pid: r.dwOwningPid,
                            rip: IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)),
                            rport: u16::from_be((r.dwRemotePort & 0xFFFF) as u16),
                            lport: u16::from_be((r.dwLocalPort & 0xFFFF) as u16),
                        },
                        r.dwState,
                    );
                }
            } else {
                println!("TCP6 rc={}", rc);
            }
        }
    }
    out
}

fn main() {
    let names = pids();
    println!("процессов: {}", names.len());
    println!("--- адаптеры ---");
    for (idx, alias, ty, op, bits, rx, tx) in adapters() {
        println!(
            "if{:<3} type={:<3} oper={:<2} flags=0x{:02x} hw={} conn={} rx={:<14} tx={:<14} {}",
            idx,
            ty,
            op,
            bits,
            bits & 1,
            (bits >> 2) & 1,
            rx,
            tx,
            alias
        );
    }
    println!("--- TCP ---");
    let t = tcp();
    let mut est = 0;
    let mut shown = 0;
    for (k, st) in &t {
        if *st == 5 {
            est += 1;
        }
        if *st == 5 && !k.rip.is_loopback() && !k.rip.is_unspecified() && shown < 8 {
            shown += 1;
            println!(
                "  {:<22} {}:{} <- :{}  pid={} {}",
                format!("{:?}", k.rip),
                "",
                k.rport,
                k.lport,
                k.pid,
                names.get(&k.pid).cloned().unwrap_or_default()
            );
        }
    }
    println!("ESTABLISHED: {} из {}", est, t.len());
    println!("--- живость счётчиков (4 тика по 1 с) ---");
    let mut prev: HashMap<u32, (u64, u64)> = adapters().into_iter().map(|a| (a.0, (a.5, a.6))).collect();
    let t0 = Instant::now();
    for i in 0..4 {
        std::thread::sleep(Duration::from_secs(1));
        for (idx, alias, ty, op, bits, rx, tx) in adapters() {
            if bits & 1 == 0 {
                continue;
            }
            let (pr, pt) = prev.get(&idx).copied().unwrap_or((rx, tx));
            if rx != pr || tx != pt || i == 0 {
                println!(
                    "  t={}с if{:<3} type={:<3} oper={} {} : +{} Б вход / +{} Б исход",
                    i + 1,
                    idx,
                    ty,
                    op,
                    alias,
                    rx.saturating_sub(pr),
                    tx.saturating_sub(pt)
                );
            }
            prev.insert(idx, (rx, tx));
        }
    }
    println!("готово за {:?}", t0.elapsed());
}
