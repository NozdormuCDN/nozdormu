//! Explicit Linux-only local fixture. No program names come from the network or pins.
use super::{Dispatcher, LIMIT, Process, Transfer, aws_lc_rs, timeout};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::process::Command;
use std::time::Instant;

fn sha256(data: &[u8]) -> String {
    let digest = aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .unwrap()
        .common
        .hash_provider
        .hash(data);
    let mut hex = String::with_capacity(64);
    for byte in digest.as_ref() {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

struct Program {
    file: File,
    digest: String,
}

impl Program {
    fn pinned(name: &str, expected: &str) -> Self {
        let mut file = File::open(name).unwrap();
        assert!(file.metadata().unwrap().is_file());
        let mut data = Vec::new();
        file.read_to_end(&mut data).unwrap();
        let digest = sha256(&data);
        assert_eq!(digest, expected, "artifact drift");
        Self { file, digest }
    }

    async fn start(&self, control: &super::Admissions, shard: u16) -> Process {
        // Execute the already checked file, then check the live child after readiness.
        let cmd = Command::new(format!("/proc/self/fd/{}", self.file.as_raw_fd()));
        let child = Process::launch(control, shard, cmd).await;
        let exe = fs::read(format!("/proc/{}/exe", child.child.id())).unwrap();
        assert_eq!(sha256(&exe), self.digest);
        child
    }
}

struct Run {
    clock: Instant,
    salt: [u8; 32],
}

impl Run {
    fn tag(&self, value: &str) -> String {
        sha256(&[self.salt.as_slice(), value.as_bytes()].concat())
    }

    fn point(&self, worker: &Process, t: &Transfer) -> String {
        let identity = t.conn.peer_identity().unwrap();
        let certs = identity
            .downcast_ref::<Vec<super::CertificateDer<'static>>>()
            .unwrap();
        assert_eq!(certs.first(), Some(&worker.cert));
        let connection = self.tag(&format!("client:{}", t.conn.stable_id()));
        let stream = self.tag(&format!("{connection}:{}", t.stream.id()));
        let handshakes = t.client.stats().outgoing_handshakes;
        assert_eq!(handshakes, 1);
        format!(
            r#"{{"at_ns":{},"protocol":"h3","connection_sha256":"{connection}","stream_sha256":"{stream}","generation":{},"shard":{},"handshakes":{handshakes},"bytes":{}}}"#,
            self.clock.elapsed().as_nanos(),
            worker.owner.instance(),
            worker.shard,
            t.body.len()
        )
    }

    async fn finish(&self, worker: &Process, mut t: Transfer, start: &str) -> String {
        t.complete().await;
        let finish = self.point(worker, &t);
        let body = sha256(&t.body);
        let expected = sha256(b"before-after");
        assert_eq!(body, expected);
        t.close().await;
        format!(
            r#"{{"start":{start},"finish":{finish},"expected_bytes":12,"expected_sha256":"{expected}","completed_sha256":"{body}","retries":0,"errors":0}}"#
        )
    }

    fn source(&self, worker: &Process, program: &Program, accepted: u64) -> String {
        let process = self.tag(&format!("worker:{}", worker.child.id()));
        format!(
            r#"{{"generation":{},"process_sha256":"{process}","artifact_sha256":"{}","accepted_handshakes":{accepted}}}"#,
            worker.owner.instance(),
            program.digest
        )
    }
}

#[tokio::test]
#[ignore = "requires a private fixture directory and two independent SHA-256 pins on stdin"]
async fn pinned_cutover() {
    let pins = std::io::read_to_string(std::io::stdin()).unwrap();
    let pins: Vec<_> = pins.split_whitespace().collect();
    assert_eq!(pins.len(), 2);
    assert_ne!(pins[0], pins[1], "identical artifacts");
    let previous = Program::pinned("./previous", pins[0]);
    let current = Program::pinned("/proc/self/exe", pins[1]);
    timeout(LIMIT, async {
        let mut salt = [0; 32];
        aws_lc_rs::default_provider().secure_random.fill(&mut salt).unwrap();
        let run = Run { clock: Instant::now(), salt };
        let dispatcher = Dispatcher::bind().await.unwrap();
        let front = dispatcher.local_addr().unwrap();
        let control = dispatcher.admissions();
        let relay = tokio::spawn(dispatcher.run());
        let mut a = previous.start(&control, 0).await;
        assert!(control.switch(Some(a.owner)));
        let old = Transfer::start(front, a.cert.clone(), &a.origin).await;
        let old_start = run.point(&a, &old);
        let mut b = current.start(&control, 1).await;
        assert_ne!(a.child.id(), b.child.id());
        assert_ne!(a.cert, b.cert);
        assert!(control.switch(Some(b.owner)));
        let switch = run.clock.elapsed().as_nanos();
        let mut new = Transfer::open(front, b.cert.clone(), &b.origin).await;
        assert_ne!(old.connection_id, new.connection_id, "reused connection");
        let new_start = run.point(&b, &new);
        new.read_prefix().await;
        a.drain(&control).await;
        let inflight = run.finish(&a, old, &old_start).await;
        let accepted_a = a.exited(&control, 1).await;
        let opened = run.finish(&b, new, &new_start).await;
        assert!(control.switch(None));
        b.drain(&control).await;
        let accepted_b = b.exited(&control, 1).await;
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        writeln!(std::io::stdout().lock(),
            r#"
G2_PAIR {{"scope":"G2.2-loopback","at_ns":{switch},"sources":[{},{}],"inflight":[{inflight}],"opened":[{opened}]}}"#,
            run.source(&a, &previous, accepted_a), run.source(&b, &current, accepted_b)
        ).unwrap();
    }).await.expect("pinned cutover timed out");
}
