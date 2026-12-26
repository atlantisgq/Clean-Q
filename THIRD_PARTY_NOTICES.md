# Third-Party Notices & Acknowledgements

`Clean-Q` is an original local implementation written in Python and vanilla HTML/CSS/JavaScript with zero bundled third-party code or non-commercial media assets.

During research and architecture design, we drew inspiration from and referenced the following open-source repositories and community discussions:

1. **[IamRamgarhia/AICacheCleaner](https://github.com/IamRamgarhia/AICacheCleaner)**
   - **What was referenced (design ideas only):** Three-tier safety rating model (Safe / Review / Protected), 100% offline Windows privacy posture, Recycle Bin safety-first cleanup workflow, and category layout ideas for AI desktop / editor caches (including `~/.gemini` and `~/.codex`).
   - **Code/assets copied:** None.
   - **License note:** Please refer to the upstream repository for its exact license terms (`NOASSERTION` reported by GitHub SPDX detector).

2. **[BISTU-guheihei/DSH-SessionManager](https://github.com/BISTU-guheihei/DSH-SessionManager)**
   - **What was referenced (design ideas only):** External standalone management approach for DeepSeek Harness (DSH), recoverable trash/quarantine workflow, active session protection awareness, and post-cleanup verification checks.
   - **Code/assets copied:** None (none of the upstream icons or CC BY-NC-SA media assets are included in Clean-Q).
   - **License note:** Please refer to the upstream repository for its exact license terms (`NOASSERTION` reported by GitHub SPDX detector).

3. **[openai/codex](https://github.com/openai/codex)** (`Apache-2.0`)
   - **What was referenced (ecosystem knowledge only):** Community issues and discussions documenting temporary file leftovers (such as `Q*.tmp`), MSIX runtime package cache behavior, `.sandbox` daily logs, and `Documents\Codex` date-named workspace structures.
   - **Code/assets copied:** None.

All referenced trademarks and product names (`ChatGPT`, `Codex`, `OpenAI`, `Antigravity`, `Google`, `DeepSeek Harness`) belong to their respective owners. Clean-Q is an independent utility and is not affiliated with or endorsed by them.
