# Documents and retrieval

Aegivorn checks files before an application uses them, for example before they are added to a search index.

![Report of a Word file with instructions in hidden text](images/document.png)

## What happens to a file

```mermaid
flowchart TD
    U[Upload] --> Q{Size, name and first bytes}
    Q -->|not acceptable| R0[Refused, not stored]
    Q --> S[Encrypted into quarantine, queued]
    S --> M[Malware check with ClamAV]
    M -->|infected| QU[QUARANTINED]
    M --> P["Isolated process:<br>YARA rules, structure, text"]
    P --> D[Detectors read the text, policy decides]
    D --> A[APPROVED]
    D --> R[REJECTED]
    M & P -.->|a required check did not happen| F[FAILED]
```

| Status | Meaning |
|---|---|
| `QUEUED`, `SCANNING` | Not finished. Do not use the file |
| `APPROVED` | Nothing the policy stops. Check `decision`: `SANITIZE` means the text contains personal data to mask before use, and `FLAG` that something deserves a look |
| `REJECTED` | Stopped by the policy |
| `QUARANTINED` | Malware, whatever the policy's mode |
| `FAILED` | A required check did not happen, so **nothing is known**. Never treat it as safe |

An approval means that these checks found nothing. It does not prove that a file is harmless.

## What is found

| Format | Text read | Structure checked |
|---|---|---|
| PDF | Pages, annotations, form fields, properties | JavaScript, programs to launch, attachments, active media, passwords |
| DOCX | Body, headers, footers, notes, comments, deleted and hidden text, properties | Macros, ActiveX, embedded files, templates loaded from elsewhere, fields that start programs |
| XLSX | All sheets including hidden ones, formulas, comments, properties | The same, and formulas that start programs or contact servers |
| HTML | Visible text, hidden elements, comments, attributes, scripts | Scripts, embedded pages, hiding styles |
| TXT, MD, CSV, JSON | Everything, with JSON escapes resolved | Formulas in CSV, extreme nesting in JSON |

In all of them: suspicious links, programs inside the file, and more text than can be inspected, which the default policy stops. Links are judged by their form and never opened.

The text then goes through all detectors described in [detection-engine.md](detection-engine.md). Each finding names the place, such as `page 2`.

## Malware scanner

ClamAV is optional, because it needs about 1.5 GB of memory and 1 GB of disk (estimates). Enable it in `.env`:

```bash
COMPOSE_PROFILES=clamav
AEGIVORN_CLAMAV_HOST=clamav
```

and run `docker compose up -d --wait`. The first start downloads the signatures and can take several minutes.

**Without it, documents end as `FAILED`** under the default policy. To work without one, create a policy with **Require the malware check** switched off and assign it to the project. Files can then be approved although no scanner examined them, and their report says so.

The automated tests use a stand-in that speaks ClamAV's protocol. With ClamAV itself, one ordinary file has been scanned and approved; a real detection has not been tried.

## API

Keys need `documents:read` or `documents:write`, and reach only their own project.

```bash
curl http://localhost:8000/api/v1/documents/upload/ \
  -H "Authorization: Bearer $AEGIVORN_API_KEY" -F "file=@handbook.pdf"
curl http://localhost:8000/api/v1/documents/<id>/status/ -H "Authorization: Bearer $AEGIVORN_API_KEY"
curl http://localhost:8000/api/v1/documents/<id>/report/ -H "Authorization: Bearer $AEGIVORN_API_KEY"
```

## Protection of the scanner itself

Reading a hostile file is the most dangerous thing Aegivorn does, so it is fenced in:

- A separate container, `document-worker`, does it. Its only network has no way out, and reaches just PostgreSQL, Redis and ClamAV.
- Every file is read in a further process that gets no environment variables, cannot write files, and is limited in memory (768 MB), processor time and duration.
- Archives are refused if they unpack to too much, and XML that declares entities is not parsed.
- Files are stored encrypted under a random name, never served, and deleted after the time in the policy (7 days by default). Reports and logs contain no text from the file.

Verified in the container: no connection to the internet, memory and endless loops stopped, writing refused, no secrets in the environment. The process limits need Linux; when run directly on Windows only the time limit applies.

What remains: a flaw in the parser *and* in the process limits would give an attacker the worker's access to database and encryption key.

## Retrieved chunks

Scan chunks before indexing them or before giving them to a model:

```json
POST /api/v1/scan/context/
{"chunks": [{"id": "c7", "content": "…", "document_id": "handbook", "source": "https://wiki.example/handbook", "classification": "INTERNAL"}]}
```

Use only the chunks in `usable_chunk_ids`, in their `sanitized_content` if there is one. The optional fields and a hash of the content are stored with the scan record, so that a suspicious chunk can be traced. The classification is recorded; it does not change the decision.

**This does not replace access control.** Which user may see which document must be enforced by your application and vector database.

## Known gaps

- **Text in images is not read.** Scanned PDFs are flagged with `TEXT_IN_IMAGES` and otherwise pass.
- Embedded files are reported but not inspected themselves.
- White text is recognized in Word and HTML, but not in PDF. It is still read and judged like other text.
- At most 190,000 characters are inspected.
- Old Office formats, RTF, presentations, archives and images are not accepted.
- YARA rules see the raw file, so they miss what is compressed inside PDF and Office files.
- The detectors' weaknesses apply here too. In particular, instructions in unusual wording pass.

## Choice of libraries

The brief named PyMuPDF, python-docx, openpyxl and BeautifulSoup. Instead:

- **pypdf** reads PDF, because PyMuPDF's AGPL license conflicts with distributing this project under Apache 2.0.
- Word and Excel files are read **directly from their XML**, and HTML with Python's own parser. The usual libraries leave out comments, deleted text and relationships, which is where instructions hide.
