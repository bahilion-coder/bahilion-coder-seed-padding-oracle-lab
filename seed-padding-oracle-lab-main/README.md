# SEED Padding Oracle Lab – CyberRangeCZ scenario

Adaptation of the SEED Labs *Padding Oracle Attack Lab* for CyberRangeCZ. Layout, image names (`seed`, mgmt_user `ubuntu`), `user-access` (seed/dees) and `chrony` follow the working `seed-bof-lab`.

| Node | Address | Role |
|---|---|---|
| attacker | 10.1.26.10 | student SEED workstation (login `seed` / `dees`) |
| oracle | 10.1.26.11 | Level-1 oracle (TCP 5000) and Level-2 oracle (TCP 6000); replaces the Docker container |
| lab-router | 10.1.26.1 | gateway (as in the template) |

Four missions, 200 platform points = 20/20: (1) padding with openssl, (2) manual attack, Level 1, (3) automated attack, Level 1, (4) automated attack, Level 2. Flags are per sandbox (APG `text` variables in `variables.yml`).
The student works only on `attacker`; the oracle is reached over TCP only. See `INSTRUCTOR_NOTES.md`.
