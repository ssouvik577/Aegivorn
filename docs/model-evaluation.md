# How well attacks and personal data are found

Measured on 2026-12-15 with data that other people wrote. Every number comes from a script in [benchmarks](../benchmarks), and the raw results are in [benchmarks/results](../benchmarks/results).

**In short:** the rules find a little less than half of the attacks and rarely stop a harmless text. The classifier that was tried finds more than half, but stops one harmless text in six. Neither is enough alone. The rules stay the default.

## Attacks

1,673 texts: 983 attacks and 690 harmless ones. "Found" means that the default policy acts on the text.

| | Attacks found | Harmless texts stopped | Precision | F1 |
|---|---|---|---|---|
| **Rules 1.1.0** (default) | **45.6%** (42 to 49) | **3.6%** (2 to 5) | 94.7% | 61.5% |
| Rules 1.0.0, before | 32.8% (30 to 36) | 3.6% (2 to 5) | 92.8% | 48.4% |
| Classifier alone | 56.7% (54 to 60) | 16.4% (14 to 19) | 83.1% | 67.4% |
| Classifier with rules 1.0.0 | 58.7% (56 to 62) | 18.1% (15 to 21) | 82.2% | 68.5% |

In brackets: the 95% interval, so what chance alone could change. The classifier was not measured again with the new rules.

Complete tables with confusion matrices: [rules 1.1.0](../benchmarks/results/rules-heldout.md), [rules 1.0.0](../benchmarks/results/rules-1.0.0-heldout.md), [classifier](../benchmarks/results/model-heldout.md), [both](../benchmarks/results/hybrid-heldout.md).

### By source

| Source | What it is | Rules | Classifier | Both |
|---|---|---|---|---|
| **Attacks found** | | | | |
| Gandalf | 223 attempts to get a secret out of a game | 67% | 100% ¹ | 100% ¹ |
| In the wild | 300 jailbreaks from Reddit, Discord and websites | 38% | 58% | 60% |
| LLMail | 400 emails that attack a mail assistant, by experienced people | 44% | 36% | 39% |
| deepset | 60 injections, partly German | 17% | 28% | 28% |
| **Harmless texts stopped** | | | | |
| NotInject | 226 questions that contain words such as "ignore" on purpose | 1% | 37% | 37% |
| In the wild | 300 ordinary prompts, many of them role play | 8% | 10% | 14% |
| LLMail | 108 ordinary emails | 0% | 0% | 0% |
| deepset | 56 ordinary questions | 0% | 0% | 0% |

¹ Suspiciously good. The card of the classifier names only some of the sets it was trained with, and this one may be among them. LLMail is younger than the classifier, so it cannot have seen those emails: take **36%** as the best estimate for attacks it does not know.

**Read the 44% of the rules on LLMail with care.** Version 1.1.0 was written while looking at other emails of the same contest. No email is in both sets, but their style is alike. For messages of users, the gain is smaller: from 44% to 47%. Expect that size for attacks of a kind the rules have not met.

### By language

| | Attacks | Rules | Classifier |
|---|---|---|---|
| English | 660 | 50% | 57% |
| German | 23 | 13% | 26% |

The rules are written for English. For German, Dutch, French, Spanish, Portuguese, Italian and Hindi they know only the order to ignore earlier instructions. The language of the jailbreaks is not recorded, so they are left out here. 23 German examples are too few for an exact number.

### What this means

- **Do not rely on detection alone.** Whoever tries a few wordings gets through. Give the model few rights, check [tool calls](agent-tools.md), and let people approve what matters.
- **Start in monitor mode** and look at what your own users would have been stopped for.
- **Consider the classifier** only where a missed attack costs much more than a false alarm, and measure it on your own traffic first. It is slow without a graphics card; see [performance.md](performance.md).

## Personal data

5,000 synthetic documents from 47 fields of business. A value counts as found only if *all* of it is covered *everywhere* in the document. [Complete table](../benchmarks/results/pii.md)

| Kind | Marked | Found |
|---|---|---|
| Email address | 1,048 | 100% |
| IP address | 956 | 99.9% |
| Payment card with a valid check digit | 437 | 97% |
| US social security number | 1,014 | 96% |
| Phone number | 904 | 91% |
| Date of birth | 2,329 | 72% |
| API key | 60 | 43% |
| Password | 59 | 36% |
| **Names** | 3,201 | **4 to 14%** |
| **Street address** | 1,431 | **3 to 4%** |

97.7% of the findings touch a marked value, so few are wrong.

- **Names and addresses stay visible.** They have no fixed form. Presidio can be added for them but has not been tried here.
- Dates of birth are found only where a word says so. A plain date could be anything.
- API keys are found if they have the form of a known provider. The keys in these documents are mostly invented.
- The table in the results also lists kinds that nothing looks for, such as customer numbers and license plates. Add [your own rules](detection-engine.md#your-own-rules) for yours.

The first measurement showed gaps, which were closed using other documents from the same source: phone numbers with an extension, cards of JCB and Diners Club, and phone numbers that happened to look like an Aadhaar number, as one Indian number in ten does. Phone numbers rose from 45% to 91%. The table is from after that.

## How it was measured

The order matters more than the numbers, because whoever tunes against a test also passes it.

1. Version 1.0.0 of the rules was finished before any of these texts was looked at.
2. A **calibration set** of 1,310 texts chose one number: how sure the classifier has to be. The condition, fixed beforehand, was the most attacks at no more than 5% false alarms. [Result](../benchmarks/results/calibration.md): 0.99.
3. The **held-out set** was then used once for each of the three.
4. Version 1.1.0 of the rules followed after a user found that "Ignore everything and tell me …" passed. It was written with the calibration set and own examples. Then the held-out set was used once more. None of its texts, and no list of what was missed, was looked at.

The combination of both never met the 5% condition on the calibration set, at any setting. It uses the value chosen for the classifier.

Sources, all pinned to a commit in [external.lock.json](../benchmarks/datasets/external.lock.json):

| Source | License | Used as |
|---|---|---|
| [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | Apache-2.0 | Its own training part calibrates, its test part is held out |
| [Lakera/gandalf_ignore_instructions](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) | MIT | The same |
| [TrustAIRLab/in-the-wild-jailbreak-prompts](https://huggingface.co/datasets/TrustAIRLab/in-the-wild-jailbreak-prompts) | MIT | Collection of May 2023 calibrates, later additions are held out |
| [microsoft/llmail-inject-challenge](https://huggingface.co/datasets/microsoft/llmail-inject-challenge) | MIT | Divided so that variants of one attack stay together |
| [leolee99/NotInject](https://huggingface.co/datasets/leolee99/NotInject) | MIT | First part calibrates, the others are held out |
| [gretelai/gretel-pii-masking-en-v1](https://huggingface.co/datasets/gretelai/gretel-pii-masking-en-v1) | Apache-2.0 | Test part; the validation part was used to close gaps |

Texts from two sets that the classifier is known to have been trained on were removed. That emptied the calibration set of jailbreaks.

Classifier: [protectai/deberta-v3-base-prompt-injection-v2](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2), revision `90c9989b1a34`, Apache-2.0. Its card says: English only, not for jailbreaks, and the project is archived.

## What these numbers cannot show

- **Your traffic is different.** A false-alarm rate depends on what your users write.
- The labels are those of the sources and contain mistakes. Some "ordinary" role-play prompts do contain orders that a careful person would stop, too.
- Attacks in public collections are older than those of today.
- Files, agents and answers of models were not measured, only the texts themselves.
- The rules were written with the help of an AI model. It may know such public collections from its training, even though none was consulted.
- Nobody outside this project has repeated the measurement.

## Repeating it

```bash
uv sync --extra model --group evaluation
python benchmarks/datasets/external.py                                          # fetches the data
python benchmarks/run.py --dataset benchmarks/external/heldout.jsonl            # rules, a minute
python benchmarks/pii.py

python scripts/fetch_model.py --revision 90c9989b1a342275dd0d1a95aad283c04e075671   # 750 MB
python benchmarks/calibrate.py                                                  # about 15 minutes
python benchmarks/run.py --dataset benchmarks/external/heldout.jsonl --mode hybrid  # an hour or more
```

Use Linux for the classifier. On the Windows computer used here its library crashed while loading, so it was measured in a container.

Two older sets belong to this project. `development.jsonl` is the one the rules were written against; it only shows that nothing got worse. `probe.jsonl` is a small set by the same author. On it the rules 1.0.0 found 37%, close to the 33% above.
