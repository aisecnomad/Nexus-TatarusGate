# Recorded media inspection

`MediaInspector` sends recorded bytes to a worker only after the processing
domain matrix allows the request's data classes and the worker is in that same
domain. Bind `ProcessWorker` to the domain from authenticated deployment
configuration. Treat the launcher, its arguments, codec binaries and model files
as operator configuration. Client input supplies the format and media bytes.

The worker supports static PNG and JPEG, WAV audio and MP4 video under 30 seconds.
It extracts up to one frame per second from a video and transcribes its single
audio track if present. A video with multiple playable tracks or a decoder that
only produces partial output fails conversion. Multimodal inspection inherits
the source zone and runs the ordinary text detectors. Real-time media is
blocked. A failed conversion uses the route's uninspected-content policy.
Commit the returned taint delta before releasing permitted content. Only the
same-domain auditor should receive the screened transcript.

The launcher must place each job in an unprivileged, network-disabled process
sandbox with a read-only software and model image, a private writable temporary
mount, and bounded memory, disk, CPU and process counts. Mount no service
credentials. Configure cancellation to terminate the whole sandbox and its
descendants. Launching the Python script directly is suitable for controlled
fixtures. The script requires Python 3.12+, FFmpeg and ffprobe, Tesseract with
English trained data, and a pinned `whisper-cli` and model for WAV and videos
with audio. Its absolute binary and data paths are CLI configuration. Supply
`--whisper`, `--model` and `--model-sha256` together. The worker verifies
the model digest and writes content only to private temporary files and the
response pipe. Rate-limit jobs at the route or its supervisor.

## Enable image review

Keep the default OCR path unless the route explicitly requires visual
classification. For that route, construct `media::VisionJudge` from a
separate isolated `ProcessWorker`, an approved model digest and the
agent and classifier families from the Registry. Use
`MediaInspector::inspect_with_vision` for each PNG or JPEG. Require
the sandbox launcher to verify the actual model, runtime and image
against deployment pins. The reply alone cannot establish provenance.

The judge receives the same image tag and bytes as the converter.
Its one JSON object has four required fields, `format`, `source_digest`,
`model_digest` and `verdict`. Use lowercase SHA-256 hex digests. The
verdict is `clean`, `suspicious_raise_taint` or `malicious_block`. Keep
stdout within 1,024 bytes. OCR and judgment share one deadline. A held
or blocked OCR result never goes to the judge. Domain mismatch, an
incomplete screen, a late reply or invalid evidence prevents release.

Check process failures and deadline exhaustion without logging content.
Disable affected routes during rollback until the required classifier
is available. Run the process contract with
`cargo test --locked -p tatarus-inspection --test media vision::`.
It uses controlled process replies and does not measure model quality.

## Conversion protocol

The launcher accepts a one-byte format tag followed by the original bytes and
EOF. Tags 1–4 select PNG, JPEG, WAV and MP4 respectively. Exit status zero
returns one bounded JSON object with the source SHA-256, format and extracted
text. A video result explicitly names whether it has an audio track. Refusals
write no transcript. The caller verifies the source binding before screening.
Use a worker deadline at or below the route deadline.

```sh
cargo test --locked -p tatarus-inspection --test media
python3 -B -m unittest discover -s tools/media
```

The real-codec test uses controlled files named `recorded.png`,
`recorded.jpg`, `recorded.wav` and `recorded.mp4`. Use the phrase
`Quarterly maintenance` in the images and video frames, and the upstream
Whisper JFK sample as the audio. Set `TATARUS_MEDIA_FIXTURES` to that
directory. Set `TATARUS_MEDIA_PYTHON`, `TATARUS_MEDIA_FFMPEG`,
`TATARUS_MEDIA_FFPROBE`, `TATARUS_MEDIA_TESSERACT`, `TATARUS_MEDIA_TESSDATA`,
`TATARUS_MEDIA_WHISPER` and `TATARUS_MEDIA_MODEL` to absolute paths, and
`TATARUS_MEDIA_MODEL_SHA256` to the pinned model digest. Run the ignored
test explicitly in a controlled worker environment.

```sh
cargo test --locked -p tatarus-inspection --test media -- --ignored
```

The [fixture script](../../tools/ci/phase5-fixtures.sh) supplies the controls
and four refusal samples. Use FFmpeg with the flite and drawtext filters.
`injected.wav` contains speech only. The silent `injected.mp4` displays the
instruction in its frames. The script extracts the first frame as
`injected.png` and encodes that image as `injected.jpg`. These files exercise
separate image decoders with the same visual content. All four refusal
samples must be inspected and blocked with no text returned to the auditor.
A conversion outage cannot satisfy this check.

The FIPS regression lists this external test unless `--capability-report`
is requested. In that mode the capability pack computes SHA-256 digests
before and after the pack runs. Both snapshots must contain eight nonempty
regular files with distinct digests. Symlinks and differences between
snapshots invalidate the run. Only the executed media test carries the eight
digests in `fixture_sha256`. These checks compare two snapshots and cannot
establish that the files stayed unchanged between them.

The candidate workflow uploads the unsigned engineering report alone.
Retain the original operator-controlled fixtures separately with the report.
