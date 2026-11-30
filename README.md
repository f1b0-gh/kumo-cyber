# Kumo Cyber

KumoTabular has open weights, so a security team can fine-tune it on its own incident data. This repository provides CPU tools for evaluating incident rankings and delivering verified source observations to Lookout. The queue evaluator accepts scores from Kumo or another ranker. [KumoTabular model card and weights](https://huggingface.co/nvidia/Kumo-Tabular)

| Tool | Question it answers |
| --- | --- |
| [Source-backed alert details](docs/source-backed-alert-details.md) | Which Sysmon record supports this Detectr finding, which process opened which target, and what access did the event report? |
| [Scenar workflow grading](docs/scenar-grading.md) | Which synthetic cases have evidence of authorized activity, an unauthorized effect, or a blocked attempt? Which cases still have unresolved evidence? |
| [Tenant queue evaluator](docs/tenant-review.md) | At the same review capacity, how many distinct attacks would each ranking bring to an analyst, and how much could unresolved cases change that comparison? |

## Run the tools

Install uv and Python 3.12, then run the tests from the project root.

```sh
uv sync --locked
uv run --locked python -m unittest discover -s tests
```

For a Scenar evaluation, collect the synthetic workflow witnesses privately. Give each ranking the same public case identifiers, tenants and eligibility times. Before freezing the queues, have the evidence custodian supply a SHA-256 digest of the private export covering case membership, grants and source evidence. Include that digest in the score receipt. Save the queue seal digest separately. At grading time, verify the export against the digest in the sealed receipt and pass the resulting grades and workflow registry to the evaluator.

A workflow can appear in several cases, so the evaluator counts distinct workflows as well as reviewed cases. A six-case example runs both tools together. [End-to-end test](tests/test_workflow_review.py)

The synthetic grades measure what happened in the generated traffic. An estimate of precision on a live tenant requires outcomes and prevalence from that population.
