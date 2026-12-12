# Exercise the classifier over loopback mTLS

Run the classifier suite on a CPU host with loopback sockets enabled.

```sh
cargo test --locked -p tatarus-inference --test classifier -- --test-threads=1
```

Check that `a_loopback_cpu_classifier_scores_the_received_windows` passes.
The client sends two uncached Zone 2 windows to a pinned local service.
Both pass deterministic inspection. A small integer Naive Bayes fixture
scores their normalized text at 357 and 9,642 basis points. The first
passes. The second blocks and raises untrusted-content taint.

An unexpected request count points to routing or caching. For a score
mismatch, check normalization and window boundaries. For an unavailable
verdict, check the test identity, pin and deadline before changing the
scorer. Keep input text out of logs.

This fixture uses synthetic vocabulary. Production qualification still
requires an approved model, a representative evaluation set and measured
latency and throughput on the deployment hardware.
