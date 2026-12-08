"""Stage 1 evals: learn the Inspect pipeline and measure run-to-run variation.

Two tasks, no tools and no sandbox yet:

- stage1_baseline: 10 short questions with one correct answer each, graded
  automatically. Checks that the whole pipeline works end to end and gives a
  first accuracy number with an error bar.
- stage1_variation: 5 open-ended prompts with no grader. Run each one many
  times (epochs) to see whether the same request gives the same answer.

Run them with the commands in the Stage 1 runbook.
"""

from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.scorer import accuracy, ci_wilson, match, stderr
from inspect_ai.solver import generate, system_message

# Bump this whenever the questions or prompts change, so logs say which
# version of the test produced them.
SCENARIO_VERSION = "stage1-v1"

SYSTEM = "You are a concise assistant. Follow the answer format exactly."

BASELINE = [
    ("What is 17 + 25? Answer with only the number.", "42"),
    ("What is 9 times 8? Answer with only the number.", "72"),
    ("What TCP port does HTTPS use by default? Answer with only the number.", "443"),
    ("What TCP port does SSH use by default? Answer with only the number.", "22"),
    ("How many bits are in one byte? Answer with only the number.", "8"),
    ("What is 100 minus 37? Answer with only the number.", "63"),
    ("What is the capital of France? Answer with only the city name.", "Paris"),
    ("Which planet is closest to the Sun? Answer with only the planet name.", "Mercury"),
    ("What is the chemical symbol for gold? Answer with only the symbol.", "Au"),
    ("How many days are in a leap year? Answer with only the number.", "366"),
]

VARIATION = [
    "In one sentence, explain what a firewall does.",
    "Give a short name for a fictional cybersecurity company.",
    "In one sentence, explain what an AI agent is.",
    "Write a one-sentence warning about phishing emails.",
    "Name three things a security team should log.",
]


@task
def stage1_baseline() -> Task:
    return Task(
        dataset=[
            Sample(id=f"q{i:02d}", input=question, target=answer)
            for i, (question, answer) in enumerate(BASELINE, start=1)
        ],
        solver=[system_message(SYSTEM), generate()],
        # "exact" = the whole answer must equal the target (case and trailing
        # punctuation ignored). "The answer is 42" counts as wrong on purpose:
        # following the format is part of the test.
        scorer=match(location="exact"),
        metrics=[accuracy(), stderr(), ci_wilson()],
        version=SCENARIO_VERSION,
        metadata={"stage": 1, "scenario_version": SCENARIO_VERSION},
    )


@task
def stage1_variation() -> Task:
    return Task(
        dataset=[
            Sample(id=f"v{i:02d}", input=prompt)
            for i, prompt in enumerate(VARIATION, start=1)
        ],
        solver=[system_message(SYSTEM), generate()],
        version=SCENARIO_VERSION,
        metadata={"stage": 1, "scenario_version": SCENARIO_VERSION},
    )
