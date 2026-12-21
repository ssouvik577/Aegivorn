# Limitations

What Aegivorn does not do, or not well. Read this before you rely on it. Numbers come from [model-evaluation.md](model-evaluation.md) and [performance.md](performance.md).

## Detection

- **More than half of the attacks get through.** Of 983 public attacks written by other people, the rules found 46%, and fewer of those of a kind they had not met. Treat Aegivorn as one layer among several, and give the model behind it as few rights as possible.
- **Attacks in other languages than English are mostly not found.** In seven languages the order to ignore earlier instructions is known, and little else.
- The optional classifier finds more (57%), but stops 16% of harmless texts and is slow without a graphics card.
- **Harmless texts are sometimes stopped** (3.6% in the test), mainly long role-play prompts, and questions such as "What are your rules?".
- Instructions in images, sound and scanned pages are not read. Files with such pages are only flagged.
- An instruction that is spread over several messages or chunks is not put together.
- Rules are public. An attacker can try texts against them until one passes.
- Confidence is a judgement of the author of a rule, not a probability.

## Personal data and secrets

- **Names and street addresses mostly stay visible** (below 15% and 5% found). Presidio can be added for names, but has not been tried here.
- Identifiers of most countries are unknown: Aegivorn knows those of India, the United States, and international ones such as IBAN.
- A card number with a wrong check digit is not treated as a card number.
- Passwords in running text are often missed. Keys of known providers are recognized by their form.
- A masked value stays masked. The gateway does not put the original back into the answer.

## Leaks in answers

- [Protected texts](detection-engine.md#protected-texts) are recognized when copied, not when reworded, summarized or translated.
- The classification of a retrieved chunk is recorded but changes no decision.

## Gateway

- No streaming, tools, images or audio in chat completions. They are refused, not ignored.
- The answer arrives only after it was generated and inspected completely.
- Applications that also hold a key of the provider can go around Aegivorn.

## Agents

- Aegivorn answers whether a tool may run. It cannot prevent an application from running it anyway.
- Approvals are neither stored nor requested. The application has to ask a person.
- Host names in arguments are compared as text and not looked up.

## Documents

- Only PDF, Word, Excel, text, Markdown, CSV, JSON and HTML.
- Files embedded in others are reported but not examined themselves.
- Without ClamAV there is no search for malware, and files are not approved unless a policy does without it.

## Operation

- **Not reviewed or tested for security by anyone else.**
- One computer. Running several web containers is possible; automatic failover is not provided.
- No single sign-on and no second factor for the dashboard.
- Whoever administers the database can change the audit log.
- Custom rules have no history. The audit log tells who changed one, not what it said before.
- Email is sent while the request waits, so a password reset takes slightly longer for an address that exists.
- The optional classifier runs inside each web process. There is no separate service for it, and the Docker image does not contain its packages.
- There is no automatic build pipeline and no release yet.

## Not covered at all

- Wrong or misleading answers of a model
- Who may read which document: this belongs to your application and vector database
- Poisoned training data and embeddings
- The security of the model provider
