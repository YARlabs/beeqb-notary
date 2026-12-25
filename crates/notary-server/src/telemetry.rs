//! Measurements in the text format of Prometheus.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Upper bounds in seconds. A write takes about 10 ms, the server gives up on nothing before 10 s.
const BOUNDS: [f64; 10] = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 10.0];

#[derive(Default)]
pub struct Histogram {
    /// Observations per bucket, not cumulative; the last one is for everything above.
    buckets: [AtomicU64; BOUNDS.len() + 1],
    sum_micros: AtomicU64,
}

impl Histogram {
    pub fn observe(&self, took: Duration) {
        let seconds = took.as_secs_f64();
        let bucket = BOUNDS.partition_point(|b| seconds > *b);
        self.buckets[bucket].fetch_add(1, Ordering::Relaxed);
        self.sum_micros
            .fetch_add(took.as_micros() as u64, Ordering::Relaxed);
    }

    /// `labels` without braces, e.g. `route="/v1/keys"`.
    fn write_samples(&self, out: &mut String, name: &str, labels: &str) {
        let (sep, plain) = match labels {
            "" => ("", String::new()),
            _ => (",", format!("{{{labels}}}")),
        };
        let mut count = 0;
        for (i, bucket) in self.buckets.iter().enumerate() {
            count += bucket.load(Ordering::Relaxed);
            let le = BOUNDS.get(i).map_or("+Inf".into(), f64::to_string);
            let _ = writeln!(out, "{name}_bucket{{{labels}{sep}le=\"{le}\"}} {count}");
        }
        let sum = self.sum_micros.load(Ordering::Relaxed) as f64 / 1e6;
        let _ = writeln!(out, "{name}_sum{plain} {sum}\n{name}_count{plain} {count}");
    }

    pub fn write(&self, out: &mut String, name: &str, help: &str) {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} histogram");
        self.write_samples(out, name, "");
    }
}

/// Answered requests by route and status. Routes come from the router, never from the caller, so
/// that nobody can fill the memory with invented paths.
#[derive(Default)]
pub struct HttpMetrics {
    routes: Mutex<BTreeMap<(String, String), Route>>,
}

#[derive(Default)]
struct Route {
    seconds: Histogram,
    statuses: BTreeMap<u16, u64>,
}

impl HttpMetrics {
    pub fn observe(&self, method: &str, route: &str, status: u16, took: Duration) {
        let mut routes = self.routes.lock().unwrap();
        let entry = routes.entry((route.into(), method.into())).or_default();
        entry.seconds.observe(took);
        *entry.statuses.entry(status).or_default() += 1;
    }

    pub fn write(&self, out: &mut String) {
        let routes = self.routes.lock().unwrap();
        let name = "notary_http_requests_total";
        let _ = writeln!(
            out,
            "# HELP {name} Answered requests\n# TYPE {name} counter"
        );
        for ((route, method), r) in routes.iter() {
            for (status, count) in &r.statuses {
                let _ = writeln!(
                    out,
                    "{name}{{route=\"{route}\",method=\"{method}\",status=\"{status}\"}} {count}"
                );
            }
        }
        let name = "notary_http_request_seconds";
        let _ = writeln!(
            out,
            "# HELP {name} Time to answer a request\n# TYPE {name} histogram"
        );
        for ((route, method), r) in routes.iter() {
            let labels = format!("route=\"{route}\",method=\"{method}\"");
            r.seconds.write_samples(out, name, &labels);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_cumulative() {
        let http = HttpMetrics::default();
        for ms in [1, 5, 30, 20_000] {
            http.observe("GET", "/healthz", 200, Duration::from_millis(ms));
        }
        let mut out = String::new();
        http.write(&mut out);
        for line in [
            "notary_http_requests_total{route=\"/healthz\",method=\"GET\",status=\"200\"} 4",
            "notary_http_request_seconds_bucket{route=\"/healthz\",method=\"GET\",le=\"0.005\"} 2",
            "notary_http_request_seconds_bucket{route=\"/healthz\",method=\"GET\",le=\"10\"} 3",
            "notary_http_request_seconds_bucket{route=\"/healthz\",method=\"GET\",le=\"+Inf\"} 4",
            "notary_http_request_seconds_sum{route=\"/healthz\",method=\"GET\"} 20.036",
            "notary_http_request_seconds_count{route=\"/healthz\",method=\"GET\"} 4",
        ] {
            assert!(out.lines().any(|l| l == line), "{line}\n{out}");
        }
    }
}
