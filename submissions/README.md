# Submitted programs

Put a program here (one folder per program) and push to GitHub. The **AI DevSecOps Agent Pipeline** will:

1. scan the code (Semgrep, Gitleaks, and rules that spot CPU/memory abuse),
2. **run it in an isolated Docker sandbox** (no network, memory/CPU/process limits, 20 second time limit) and record its CPU and memory,
3. fail the check if it behaves like a resource hog, memory bomb or fork bomb, and
4. publish the results to the dashboard (Programs page).

```
submissions/
  my_program/
    main.py          # entry point (main.py, app.py, run.py or main.sh; or add program.json: {"entry": "start.py"})
```

Try it: copy a folder from `examples/programs/` (for example `cpu_hog`) into this folder and push. The check should fail.
Python and shell programs are supported.
