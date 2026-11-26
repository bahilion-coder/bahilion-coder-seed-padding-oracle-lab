# Instructor notes

Topology, accounts, image names and playbook layout follow the `seed-bof-lab` sandbox that deploys without errors (image `seed`, mgmt_user `ubuntu`, login `seed` / `dees` without sudo, network `lab-switch` 10.1.26.0/24, router `standard.small`, `groups: []`).

## What replaced the Docker container
The original image `handsonsecurity/seed-server:padding-oracle` is a closed binary with a fixed secret. This scenario runs `/opt/lab/oracle.py` (systemd `lab-oracle`) on the `oracle` VM, same protocol as the SEED oracle (hex `IV+ciphertext` in, `Valid` / `Invalid` out; Level 1 on 5000 with fixed key/IV, Level 2 on 6000 with a new key and IV per connection). Secrets come from APG variables, are written to root-only files by Ansible (`copy content:`) and never appear in a shell command or in source code. The student has no shell on `oracle`.

## Missions

| # | Mission | Points | Hints (penalty) | Flag |
|---|---|---:|---|---|
| 1 | Padding with openssl (`-nopad`) | 30 | 5, 10, 15 | `flag_m1_padding` = plaintext of `~/lab/task1/secret.enc` |
| 2 | Manual attack, Level 1 (D2, 6+ bytes) | 45 | 5, 10, 20 | oracle answers `ANSWER <hex of last n bytes of D2>` with `FLAG(M2)=flag_m2_manual` |
| 3 | Automated attack, Level 1 (whole message) | 50 | 5, 10, 20 | oracle answers `MESSAGE <text>` with `FLAG(M3)=flag_m3_level1` |
| 4 | Automated attack, Level 2 | 75 | 5, 10, 20 | the secret is the sentence `flag_m4_level2` itself |
| | **Total** | **200** | | |

Scoring: 200 internal points = 20/20 (grade = points / 10); hints 5, 10 and min(20, max − 15). The report questions of the SEED handout are not part of the automatic grade.

## Anti-cheating
Level-1 key and message are derived (SHA-256) from root-only APG values, so they differ per sandbox and cannot be guessed. Mission 2 needs a real D2 of this sandbox (48-bit minimum, no brute force); Mission 3 needs the exact 29-byte message. Level 2 gives a new key per connection, so no ciphertext can be reused.

## Tested locally
The oracle was run with test secrets and a reference attack: D2 proof (6+ bytes accepted, 4 bytes rejected), full Level-1 message, Level-2 sentence of 6 blocks, a different ciphertext per Level-2 connection. `ansible-playbook --syntax-check` passes. **Not yet verified on the real cloud:** deployment of the two SEED VMs and the `python3-cryptography` import on the SEED image (the oracle only needs `Cipher/ECB/CBC`, available in the old version too).

## Items to confirm
- Level-2 attack time: ~4096 queries per block on average; a 100-character sentence takes a few thousand to tens of thousands of local requests, well under a minute on a LAN.
- If the SEED image lacks `xxd`/`nc`, the attacker role installs `xxd` and `netcat-openbsd`.
