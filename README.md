# CS 666 project: random IVs vs counters in CTR mode

Experiments for the CS 666 project on when CTR mode needs a birthday term in its security bound.

## What is here
- `harness.py`: the LR (left/right) game, three one-block schemes (random-IV CTR, stateful CTR, nonce-based CTR), the birthday attack, the nonce-reuse attack, and the exact collision probability.
- `experiments.py`: extra runs (dense q sweep, short IV, CBC$ with the same attack, multi-block CTR$, HMAC as the PRF, IVs without replacement). Imports `harness.py`.
- `results.json`, `ctr_birthday_sweep.png`, `experiments_output.txt`: outputs of `experiments.py`.

## Run
Needs Python 3 and only the standard library. The plot also needs matplotlib (`pip3 install matplotlib`); without it the script prints the tables and skips the plot.

```
python3 harness.py        # about 45 seconds: the main results table
python3 experiments.py    # about 3 minutes: extra experiments, plot and results.json
```
Run both from this folder so `experiments.py` can import `harness.py`.

## Conventions
- Block size n = 16 bits unless stated. The "random function" is a dict filled on demand with `secrets.randbits(n)`: the ideal world used in the proofs, not a real PRF (experiment E5 swaps in truncated HMAC-SHA256).
- Advantage = Pr[Right => 1] - Pr[Left => 1], the course's LR definition. This is not the Katz-Lindell |Pr - 1/2|, which differs by a factor of 2.
- Stateful CTR measuring about 0 only shows that this attack fails against it. The security claim comes from the proof.
