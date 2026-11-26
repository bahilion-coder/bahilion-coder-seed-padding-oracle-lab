PADDING ORACLE ATTACK LAB - quick reference
===========================================
Network 10.1.26.0/24:  attacker 10.1.26.10 (this machine)    oracle 10.1.26.11

  Level-1 oracle   10.1.26.11  port 5000   (key and IV fixed)        -> Missions 2 and 3
  Level-2 oracle   10.1.26.11  port 6000   (new key+IV per connection) -> Mission 4

  nc 10.1.26.11 5000        connect; the oracle prints hex(IV + ciphertext). Send  hex(IV + ciphertext)
                            lines; the answer is  Valid  or  Invalid  (padding check only).

Files in ~/lab
  task1/               Mission 1: secret.enc, key.txt, iv.txt  (AES-128-CBC)
  manual_attack.py     Mission 2: skeleton of the manual attack (one byte of D2 per run)
  auto_attack.py       Missions 3 and 4: skeleton of the automated attack

Rules
  * You work ONLY on this machine. The oracle is a user machine: you reach it with TCP connections, never with a shell.
  * Flags are different in every sandbox. Missions 2 and 3 release their flag when you PROVE the result to the
    oracle on port 5000 (see the mission text); Mission 1 and 4: submit the plaintext you recovered.
