use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use irrd_rpsl::{parse_object, Paragraphs};

const ROUTE: &str = "route:          192.0.2.0/24\ndescr:          Example route\norigin:         AS65000\nmember-of:      RS-EXAMPLE\nnotify:         noc@example.net\nmnt-by:         MAINT-EXAMPLE\nchanged:        noc@example.net 20230803\nsource:         RADB\nlast-modified:  2023-11-13T16:17:56Z\n";
const AS_SET: &str = "as-set:         AS-EXAMPLE\ndescr:          Example\nmembers:        AS1, AS2, AS3, AS4, AS5, AS6, AS7, AS8, AS9\n                AS10, AS11, AS12, AS-OTHER\ntech-c:         DUMY-RIPE\nadmin-c:        DUMY-RIPE\nmnt-by:         EX-MNT\nsource:         RIPE\n";

fn benches(c: &mut Criterion) {
    let mut g = c.benchmark_group("parse_object");
    g.throughput(Throughput::Bytes(ROUTE.len() as u64));
    g.bench_function("route", |b| b.iter(|| parse_object(std::hint::black_box(ROUTE), None).unwrap()));
    g.throughput(Throughput::Bytes(AS_SET.len() as u64));
    g.bench_function("as_set", |b| b.iter(|| parse_object(std::hint::black_box(AS_SET), None).unwrap()));
    g.finish();
    let dump: String = (0..1000).map(|_| format!("{ROUTE}\n")).collect();
    let mut g = c.benchmark_group("paragraphs");
    g.throughput(Throughput::Bytes(dump.len() as u64));
    g.bench_function("split_1000", |b| {
        b.iter(|| {
            let mut p = Paragraphs::new(std::io::Cursor::new(dump.as_bytes()), 1 << 20, true);
            let mut n = 0;
            while p.next_paragraph().unwrap().is_some() {
                n += 1;
            }
            n
        })
    });
    g.finish();
}

criterion_group!(all, benches);
criterion_main!(all);
