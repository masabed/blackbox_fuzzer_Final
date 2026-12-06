# Run the 19 local merchants with the LLM enabled

Run these commands from the `Blackbox_Fuzzer_Final` repository root in PowerShell. The runner uses the existing `local_targets` copies and target profiles; it does not read other merchant resources.

The merchant application copies and their Docker files are local test fixtures and are not included in this repository branch. Stage the 19 sites under `local_targets/<site>/docker` before using this runner; its `--dry-run` validates the expected paths and ports.

## One-time setup

1. Start Docker Desktop. The script checks the engine before starting any target.
2. Configure the provider and a model available to your account in `config.yaml`. The current file selects `anthropic` and `claude-opus-4-8`; the script's one-call smoke check will reject an unavailable model before starting Docker.
3. Put the corresponding API key in the repository-root `.env` file (or an environment variable). For the current Anthropic configuration, the file needs a line like `ANTHROPIC_API_KEY=your-key-here`. Do not put the key in `config.yaml`, reports, or command arguments.
4. If using Anthropic, install its SDK into the Python environment that runs `run.py`:

   ```powershell
   python -m pip install "anthropic>=0.40"
   ```

For another supported provider, set `llm.provider`, `llm.model`, and, when needed, `llm.base_url` and `llm.api_key_env` in `config.yaml`. The runner reads those settings and never adds `--no-llm`.

## Validate, pilot, then finish

```powershell
python -X utf8 local_targets/run_llm_campaign.py --dry-run
python -X utf8 local_targets/run_llm_campaign.py --campaign llm_19_targets --targets funson86-funshop
python -X utf8 local_targets/run_llm_campaign.py --campaign llm_19_targets --resume --jobs 2
```

The first command validates all 19 profile and Compose paths, including published host port collisions, without starting containers or making an API call. The pilot makes one small provider smoke call, starts one site, runs `run.py --llm`, and checks that successful LLM calls were recorded. The final command skips successful sites and runs up to two remaining sites at once. Repeating it with `--resume` retries failed or partial sites after a machine restart or interruption.

`--jobs` sets the maximum number of concurrent sites. Start with `--jobs 2` on this Docker Desktop setup (16 GB assigned); try `--jobs 3` only if memory use and provider rate limits remain comfortable. Each worker has its own Compose project, database volume, published ports, fuzzer process, and console log. The campaign manifest is shared safely between workers. The default remains one site at a time. If provider calls start failing or falling back, resume with fewer jobs. Pressing Ctrl-C stops active scans and retains their volumes; `--resume` picks up unfinished work.

The runner reuses the Docker images and seeded database volumes from the baseline campaign, waits for each web app to respond, and stops its containers after the scan. It never passes `-v` to `docker compose down`. Fordiquez automatically uses a 45-second HTTP timeout because that app was slow in the baseline run. Use `--build` only if an image needs rebuilding, and `--targets PROFILE ...` to run a subset; `--list` prints valid profile names.

## Read the results

The campaign index is `reports/campaigns/llm_19_targets/summary.md`. Its JSON manifest and per-site console logs are in the same directory. Each detailed fuzzer report remains under `reports/<profile>/<run-id>/report.md`.

On Windows, OneDrive can briefly lock the shared campaign manifest. The runner retries those writes and saves each completed site in `reports/campaigns/llm_19_targets/entries/`; `--resume` restores any completed entry missing from the shared manifest. If a site never produced a fuzzer log, it did not reach the scan and will be retried.

Fordiquez may take several minutes to finish Laravel setup before Apache starts. In an isolated check its home page returned HTTP 200 in about 44 seconds, so the runner gives that site's readiness request 60 seconds. If it still times out, inspect `reports/campaigns/llm_19_targets/fordiquez-laravel-store.startup.log` and retry it alone with `--targets fordiquez-laravel-store --resume --jobs 1`.

A site is marked `success` only when `report.json` says LLM mode was enabled, at least one successful provider call is recorded under that run's `artifacts/llm/`, and the run log has no LLM fallback warning. `partial` means some LLM steps fell back to heuristics; `failed` means the run did not produce usable LLM evidence. Inspect the per-site campaign log and use `--resume` after fixing the provider, model, or target.

These runs reuse the existing test databases. They are operational LLM reruns, not a controlled baseline-versus-LLM experiment from identical initial database states. The LLM may propose more hypotheses and consume paid API tokens; start with the pilot to check model access and request volume.
