#![forbid(unsafe_code)]

use std::io::{BufRead, BufWriter, Write};

use runtime::RuntimeWorker;
use runtime_host::{HostRequest, WorkerResponse, decode_frame, encode_frame};

fn main() {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = stdin.lock();
    let mut writer = BufWriter::new(stdout.lock());
    let mut worker = RuntimeWorker::new();

    let mut line = String::new();
    loop {
        line.clear();
        let Ok(bytes) = reader.read_line(&mut line) else {
            break;
        };
        if bytes == 0 {
            break;
        }
        let (resp, should_exit) = match decode_frame::<HostRequest>(&line) {
            Ok(req) => worker.handle(req),
            Err(err) => (
                WorkerResponse::Error {
                    code: "bad_frame".to_owned(),
                    message: err.to_string(),
                },
                false,
            ),
        };
        let Ok(encoded) = encode_frame(&resp) else {
            break;
        };
        if writer.write_all(encoded.as_bytes()).is_err() || writer.flush().is_err() {
            break;
        }
        if should_exit {
            break;
        }
    }
}
