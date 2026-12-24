mod layering;

fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [task] if task == "check-layering" => layering::check(),
        [flag] if flag == "--help" || flag == "-h" => println!("cargo xtask check-layering"),
        _ => {
            eprintln!("usage: cargo xtask check-layering");
            std::process::exit(2);
        }
    }
}
