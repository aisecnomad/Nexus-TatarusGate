//! Core framework for security regression tests.
//!
//! Each test is a struct implementing `SecurityTest`. The harness runs them,
//! collects results, and fails the CI gate if any regression is detected.

use std::fmt;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Critical => write!(f, "CRITICAL"),
            Self::High => write!(f, "HIGH"),
            Self::Medium => write!(f, "MEDIUM"),
            Self::Low => write!(f, "LOW"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestVerdict {
    Pass,
    Fail,
    Skip,
}

impl fmt::Display for TestVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pass => write!(f, "PASS"),
            Self::Fail => write!(f, "FAIL"),
            Self::Skip => write!(f, "SKIP"),
        }
    }
}

#[derive(Debug)]
pub struct SecurityTestResult {
    pub name: String,
    pub category: String,
    pub severity: Severity,
    pub verdict: TestVerdict,
    pub duration: Duration,
    pub detail: String,
    pub cwe: Option<String>,
    pub owasp: Option<String>,
    pub atlas: Option<String>,
}

impl fmt::Display for SecurityTestResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} | {} | {} | {:?}",
            self.verdict, self.severity, self.category, self.name, self.duration
        )?;
        if !self.detail.is_empty() {
            write!(f, " | {}", self.detail)?;
        }
        if let Some(cwe) = &self.cwe {
            write!(f, " | {cwe}")?;
        }
        Ok(())
    }
}

pub trait SecurityTest: std::fmt::Debug {
    fn name(&self) -> &'static str;
    fn category(&self) -> &'static str;
    fn severity(&self) -> Severity;
    fn cwe(&self) -> Option<&'static str> {
        None
    }
    fn owasp(&self) -> Option<&'static str> {
        None
    }
    fn atlas(&self) -> Option<&'static str> {
        None
    }
    fn run(&self) -> (TestVerdict, String);
}

pub fn run_all(tests: &[Box<dyn SecurityTest>]) -> Vec<SecurityTestResult> {
    let mut results = Vec::with_capacity(tests.len());

    for test in tests {
        let start = Instant::now();
        let (verdict, detail) = test.run();
        let duration = start.elapsed();

        results.push(SecurityTestResult {
            name: test.name().to_string(),
            category: test.category().to_string(),
            severity: test.severity(),
            verdict,
            duration,
            detail,
            cwe: test.cwe().map(String::from),
            owasp: test.owasp().map(String::from),
            atlas: test.atlas().map(String::from),
        });
    }

    results
}

pub fn report(results: &[SecurityTestResult]) -> bool {
    println!("\n{}", "=".repeat(60));
    println!("  TatarusGate Security Regression Pack");
    println!("{}\n", "=".repeat(60));

    let mut pass = 0u32;
    let mut fail = 0u32;
    let mut skip = 0u32;

    for r in results {
        println!("{r}");
        match r.verdict {
            TestVerdict::Pass => pass += 1,
            TestVerdict::Fail => fail += 1,
            TestVerdict::Skip => skip += 1,
        }
    }

    let total = results.len();
    println!("\n---");
    println!("Total: {total} | Pass: {pass} | Fail: {fail} | Skip: {skip}");

    if fail > 0 {
        println!("\nSECURITY REGRESSION DETECTED");
        for r in results.iter().filter(|r| r.verdict == TestVerdict::Fail) {
            println!("  - [{}] {}: {}", r.severity, r.name, r.detail);
        }
    }

    fail == 0
}
