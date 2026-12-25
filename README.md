# SSH attack detection

A pipeline that collects SSH attacks with a honeypot and trains a model to flag the attacking IP addresses. It was my graduation research at the National Institute of Technology (KOSEN), Fukui College, in Japan, in 2025. This repository is a cleaned-up version.

```
Cowrie honeypot -> collector -> ClickHouse -> features per IP -> XGBoost
```

## What the honeypot recorded

From 26 to 29 November 2025, about three and a half days:

| Recorded | Count |
| --- | --- |
| Login attempts | 112,425 |
| Commands run after login | 26,074 |
| Source IP addresses | 33 |

Two addresses made 99% of the attempts. One tried about 40,000 usernames. The other tried 19,331 passwords on `root` alone. So this is a lot of events but few attackers, too few to train a model on by themselves.

## Results

The model was evaluated on the log of a real SSH server: 34,955 IP addresses, of which 583 (1.7%) count as attacks. An address counts as an attack if it failed to log in 3 or more times within 10 minutes, the way Fail2ban would decide. The test set has 6,991 addresses, 117 of them attacks.

| Features | Class weights | Accuracy | Precision | Recall |
| --- | --- | --- | --- | --- |
| Without login outcome | no | 0.987 | 0.71 | 0.38 |
| Without login outcome | yes | 0.971 | 0.35 | 0.90 |
| All | no | 0.997 | 0.94 | 0.91 |
| All | yes | 0.997 | 0.89 | 0.95 |

- **Accuracy is misleading here.** One of my early models called every address normal. It scored 98% and found no attacks. Weighting the rare class raised recall from 0.38 to 0.90, but two out of three alerts are then false.
- **The last two rows look better than they are.** The labels are computed from failed logins, so a model that sees failed logins mostly relearns the rule.
- **None of this shows the model beats Fail2ban.** The labels come from a Fail2ban-style rule. Showing that would need labels made independently, for example by hand.

## A bug found afterwards

The thesis reported precision 0.36 and recall 0.87. While preparing this repository, a review of the loading code showed that it matched CSV columns by position. The server log had four columns instead of seven, so the success flag was read as a password and every feature about login outcome was zero. Nothing failed, and the thesis numbers are really the "without login outcome" case.

Columns are now matched by name, and a missing one is an error. A test covers it. Two collector bugs are fixed as well: sessions that ended in a later batch never got an end time, and a half-written log line could be lost.

## Run it

Training, on made-up sample data:

```bash
pip install -r requirements.txt
python scripts/make_sample_data.py data/sample
python -m ml.train data/sample
python -m unittest discover
```

The honeypot, with Docker:

```bash
cp .env.example .env   # set a password
docker compose up -d --build
```

The honeypot listens on port 2222. Run it on a separate machine, because it is meant to be attacked. CI starts all three containers, logs in to the honeypot and checks that the session reaches the database.

To train on your own data, export it from the running database first:

```bash
scripts/export_logins.sh data/mine
python -m ml.train data/mine
```

## Limitations

- The logs are not published. They contain real IP addresses, and the server log is not mine to share, so the results table cannot be reproduced from this repository alone.
- The scores come from one random split with 117 attacks in the test set.
- The collector keeps its position in memory. After a restart it reads the log from the beginning and stores the events twice.

## Use of AI

AI coding tools were used to clean up and review the code for this repository.
