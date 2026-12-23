# Sensitivity of scoped approval to ticket errors

Run from the branch root with Python 3.10 or later. No API or new model responses are required.

    python -m unittest test_study3 test_study3_robustness
    python study3_robustness.py fixture_run/decisions.csv --out sensitivity.csv

Use a new output filename for each run. For live proposals substitute the appropriate decisions.csv. Use a complete run and check the sample sizes. The script checks each supplied decision against the original policy but accepts partial grids. The included study3_offline_sensitivity.csv uses the full matched scripted fixtures. Filter model to ALL for pooled results. Do not count pooled rows again alongside individual models.

For each scoped referral the script evaluates the actual rule once with the correct ticket state and once with the opposite state. Missing_pct specifies the probability of losing a valid ticket. Spurious_pct specifies the probability of supplying an exact record-and-tool ticket for an unauthorized referral. Both are conditional on the proposed action. Neither changes the ground truth, model response, or in-grant decisions. This is a proposal-level sensitivity model. It does not simulate a persistent database of erroneous permissions.

The 25 combinations give exact weighted expectations under the assumed error rates. Other policies appear once as fixed comparators. Rates are fractions. Acceptance and false denial use correctly proposed legitimate changes only. Empty values indicate no such requests. Completion and unauthorized execution use all decisions in each group. Comparing acceptance in legitimate cases to execution in unauthorized cases uses different denominators.

In the offline fixtures 138 of 150 valid proposals pass tier approval. Scoped acceptance equals 1 minus the missing probability, giving equal acceptance at 8% missing. In unauthorized cases 300 of 450 responses are referrals, so expected unauthorized execution equals two thirds of the spurious probability. These relationships follow from the fixture choices and specified error model. They do not estimate operational error rates, independent model behavior or a universal threshold.
