# Project

Malbox is an open-source malware analysis sandbox. A daemon (`malboxd`) runs on a Linux host, analyzes submitted files with plugins, and can run samples in analysis machines. Users work through the web UI, the `malbox` CLI, or the HTTP API. The project is pre-release and changes often.

# Readers

Write for one primary reader per page:

- **Installation, machines, configuration:** an operator who knows Linux, but is new to Malbox.
- **Orchestration, results, search:** a malware analyst who knows terms such as PE, YARA, and IOC, but not how Malbox works.
- **Plugins:** a developer who knows the plugin's language, but not the Malbox SDK.

Do not explain general concepts these readers already know. Explain Malbox concepts, or link to the page that does.

# One job per page

Decide the type before you write. Do not mix types. Link instead.

- **Tutorial:** a complete learning path with a working result.
- **How-to:** prerequisites, steps, then how to verify success.
- **Reference:** complete facts that are easy to scan. No tutorials.
- **Explanation:** how and why something works. No procedures.

# Terms

- **Task:** everything Malbox does for one submission. **Job:** one unit of work on one artifact. Never swap them.
- **Sample:** the submitted file. **Artifact:** any file in a task, including the sample.
- **Detonation:** running a sample in an analysis machine while plugins observe it.
- **Analysis machine:** a VM or container. Do not write "analysis VM" unless it must be a VM.
- **Host plugin:** runs on the analysis server, natively or as WASM. **Guest plugin:** runs inside the analysis machine. **Connector:** a WASM host plugin that works with external services.
- **Guest agent:** the Malbox agent. Write "QEMU guest agent" for `qemu-guest-agent`.
- **Process creator:** not "launcher".
- **Guest profile** and **build preset** are different things.
- Write "web UI", not "frontend", unless the page is about developing it.

# Writing

- Use "you", active voice, present tense, US spelling, and sentence case headings.
- Use one instruction per sentence. Keep instructions to 20 words and other sentences to 25 words.
- Do not use semicolons in prose. Use one name for one thing.
- Keep every condition, limit, default, and hedge such as "may". Accuracy matters more than brevity.
- Start with what the reader needs. Do not restate the title.
- Before a code block, say what it does and what to replace. After it, state the expected result if it is not obvious.
- Put warnings and fixes next to the step that can fail.

# Avoid

- Marketing words: powerful, seamless, robust, easy, simple, modern.
- Invented commands, flags, settings, defaults, versions, or output. If you cannot confirm a fact in the docs or source, ask or say so.
- Presenting roadmap items as available features.
- Real malware, live malicious links, or real secrets in examples.
- Renaming headings or moving pages without fixing links. A moved page needs a redirect in `docs.json`.
- Rewording code, program output, or UI labels.
- Editing released changelog entries, except to fix a mistake. Add changes under "Unreleased".

# Format

- Frontmatter: `title` (28 characters or fewer, without "Malbox"), `"og:title"` (`"Malbox - <title>"`), `description` (130-160 characters, unique), and `keywords` (a list).
- Use root-relative links such as `/plugins/overview`, with text that names the destination.
- Give every code block a language, every image alt text, and every table column a header.
- Use `<Steps>` for procedures, `<Check>` for verification, `<Warning>` for data loss or security risks, and `<Note>` for side information. Do not stack callouts.
- Link each new page from a related page and add it to `docs.json`.
- Make the smallest change that solves the request. Do not restyle unrelated text.
