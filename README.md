# SSH attack detection

A pipeline that collects SSH attacks with a honeypot, and an experiment in flagging suspicious IP addresses with machine learning. It was my graduation research at the National Institute of Technology (KOSEN), Fukui College, in Japan, in 2025. This repository is a cleaned-up version.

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

The plan was to test on a second SSH log. The server log I received turned out to be a web access log, so I applied the same features to web requests: each request counts as an attempt, a 2xx status as a success and a 4xx status as a failure. **The model has not been tested on SSH traffic from a real server.**

The log has 34,955 IP addresses. An address counts as suspicious if it caused 3 or more 4xx responses within 10 minutes, similar to how Fail2ban works. That is 583 addresses (1.7%). The test set has 6,991 addresses, 117 of them suspicious.

| Features | Class weights | Accuracy | Precision | Recall |
| --- | --- | --- | --- | --- |
| Without success/failure | no | 0.987 | 0.71 | 0.38 |
| Without success/failure | yes | 0.971 | 0.35 | 0.90 |
| All | no | 0.997 | 0.94 | 0.91 |
| All | yes | 0.997 | 0.89 | 0.95 |

- **Accuracy is misleading here.** One of my early models called every address normal. It scored 98% and found nothing. Weighting the rare class raised recall from 0.38 to 0.90, but two out of three alerts are then false.
- **The last two rows look better than they are.** The labels are computed from failures, so a model that sees failures mostly relearns the rule.
- **None of this shows the model beats Fail2ban.** The labels come from a Fail2ban-style rule. Showing that would need labels made independently, for example by hand.
- **The labels are rough.** 16% of the suspicious addresses identify themselves as search bots or monitoring tools.
- **The scores are stable.** For the second row, 15 other splits gave precision 0.32 ± 0.01 and recall 0.90 ± 0.02. Training on the first week and testing on the second gave 0.33 and 0.83.
- **The gain over a simple rule is modest.** Flagging every address with 3 or more requests in one minute gives precision 0.23 and recall 0.97.

## A bug found afterwards

The thesis reported precision 0.36 and recall 0.87. While preparing this repository, a review of the loading code showed that it matched CSV columns by position. The server log had four columns instead of seven, so the success flag was read as a password and every feature about success or failure was zero. Nothing crashed, and the thesis numbers are really the "without success/failure" case.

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
- Features are computed over an address's whole history, so this is analysis after the fact, not live detection.
- The collector keeps its position in memory. After a restart it reads the log from the beginning and stores the events twice.

## Use of AI

AI coding tools were used to clean up and review the code for this repository.
