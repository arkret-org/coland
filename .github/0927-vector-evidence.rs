fn main() {
    macro_rules! report {
        ($suite:expr, $run:expr) => {
            match $run {
                Ok(result) => {
                    for case in result.cases {
                        println!("{}\t{}\t{}", $suite, case.case_id, case.assertions);
                    }
                }
                Err(error) => {
                    eprintln!("{}: {error:#}", $suite);
                    std::process::exit(1);
                }
            }
        }
    }
    report!("realm_join", cotest_realm_join_candidate_runner::run_realm_join_candidate_suite());
    report!("mls_governance", cotest_mls_governance_binding_runner::run_mls_governance_binding_suite());
    report!("relation_structural", cotest_relation_structural_realm_runner::run_relation_structural_realm_suite());
}
