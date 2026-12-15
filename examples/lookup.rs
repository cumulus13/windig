//! Minimal library usage: `cargo run --example lookup -- example.com 1.1.1.1`

use windig::name::Name;
use windig::servers::Upstream;
use windig::types::RecordType;
use windig::{cli, query};

fn main() -> windig::error::Result<()> {
    let mut args = std::env::args().skip(1);
    let host = args.next().unwrap_or_else(|| "example.com".into());
    let server = args.next().unwrap_or_else(|| "1.1.1.1".into());

    let opts = match cli::parse(std::slice::from_ref(&host))? {
        cli::Action::Run(o) => *o,
        _ => unreachable!(),
    };
    let upstream = Upstream::from_ip(server.parse().expect("server must be an IP address"));
    let out = query::resolve(&opts, &upstream, &Name::parse(&host)?, RecordType::A, true)?;
    for r in &out.response.answers {
        println!("{} {} {}", r.name, r.rtype, r.rdata.to_text());
    }
    Ok(())
}
