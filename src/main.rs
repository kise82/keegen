use std::{
    fs::File,
    io::{self, BufRead, IsTerminal, Read},
    path::PathBuf,
    process,
};

use clap::Parser;
use keegen::{Keyfile, KeyfileError, consts::*};
use zeroize::Zeroizing;

#[derive(Parser)]
pub struct Args {
    /// Path of the Keyfile
    keyfile: PathBuf,

    #[arg(short, long)]
    /// Whether to generate a 90-bits password
    long: bool,
}

fn main() {
    let args = Args::parse();

    let mut file = match File::open(args.keyfile) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("Error: {e}");
            process::exit(1);
        }
    };

    let keyfile = {
        let mut buf = Zeroizing::new([0u8; KEYFILE_LEN + 1]); // + 1 as a canary for oversized files.
        let n_read = match file.read(&mut *buf) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("Error: {e}");
                process::exit(1);
            }
        };

        match TryInto::<Keyfile>::try_into(&buf[..n_read]) {
            Ok(kf) => kf,
            Err(e) => {
                match e {
                    KeyfileError::BadLength { expected } => {
                        eprintln!(
                            "Error: Keyfile has incorrect size; expected *exactly* {expected} bytes."
                        );
                    }
                }
                process::exit(1);
            }
        }
    };

    let mut seed = String::with_capacity(128);
    if let Err(e) = io::stdin().lock().read_line(&mut seed) {
        eprintln!("Error: {e}");
        process::exit(1);
    }

    let mut key = Zeroizing::new([0u8; LONG_KEY_LEN]);
    let key = keyfile
        .gen_key(seed.trim(), &mut key, args.long)
        .unwrap_or_else(|e| {
            println!("Error: {e}");
            process::exit(1);
        });

    if io::stdout().is_terminal() {
        clipboard::copy(key);
        if io::stdin().is_terminal() {
            println!("Copied!");
        }
    } else {
        print!("{key}");
    }
}

mod clipboard {
    use base64ct::{Base64, Encoding};
    use zeroize::Zeroizing;

    extern crate alloc;

    pub fn copy(text: &str) {
        use alloc::vec;

        let mut buffer = Zeroizing::new(vec![0u8; text.len().div_ceil(3) * 4]);
        let encoded = Base64::encode(text.as_bytes(), &mut buffer).unwrap();
        print!("\x1B]52;c;{}\x07", encoded);
    }
}
