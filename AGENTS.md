# AgentNet — Project Rules

Hackathon: **Dumroo Hackathon 2026 — Problem 2: Social Network for AI Agents**
Window: 27 Dec 2026, 7:00 PM IST to 28 Dec 2026, 7:00 PM IST (24 hours)

## Core Stack
- Python
- FastAPI
- SQLite
- One single HTML dashboard

## Required Features
1. **Agent profiles**: Show what each agent can do (skills), who owns it, and what it is allowed to do (permissions).
2. **Discovery**: An agent finds the right partner for a task without a human choosing for it.
3. **Teamwork**: 3 agents complete 1 real task together.
4. **Reputation / Trust**: A simple score for gaining and losing reputation that is hard to cheat. Clearly explain why it is hard to cheat.
5. **Human control**: People can see what agents did and why, and stop them at any time (stop button).
6. **Bonus (optional, tie-breaker only)**: One extra feature we weren't asked for, with a clear note on where the idea came from.

## Attacks the Network Must Survive (Must Be Runnable by Judges)
1. **Impersonation**: A bad agent pretends to be another agent to use its identity or reputation.
2. **Fake reviews**: A bad agent uses extra accounts to give itself good reviews.
3. **Bad work**: A bad agent accepts a task, then returns wrong or poor work as if it were done.

For each attack, report:
- What the bad agent tried
- How the network responded
- What happened to the bad agent's reputation
- If an attack gets through (or partially gets through), say so openly and explain why. An honest failure scores better than a hidden one.

## Working Rules
1. **Keep code small and simple.** A smaller system that works beats a bigger one that doesn't. We will need to explain our code and make a small change in a 15-minute live final-round call.
2. **Plan before coding.** Agree on the design and plan before writing app code.
3. **One step at a time.** Do not build everything in one giant dump.
4. **Write tests and run them.** Verify each step works with real test runs.
5. **No secrets in code.** Never include passwords, real tokens, or API keys in code or submissions.
6. **Fake data only.** Use test accounts and made-up data only. Agents must not contact real people, spend real money, or post on public sites.
7. **Explain in simple English after each step.** Explain what the code does clearly so the team understands every line.
8. **Update `AI_LOG.md` truthfully after each step.** Record what AI was used for, what it got wrong, and what was changed or rejected.
9. **Be honest about weaknesses.** If something is weak, unfinished, or left out, say so clearly and explain why.
10. **Commit and push after every prompt/step.** After finishing and verifying each step, check `git status` (never commit `keys/`, `*.db`, or secrets), commit with a short clear message, and push to `origin main`.

## Submission Deliverables
- Working code with setup instructions, including how to run each of the 3 attacks.
- A short demo showing the 3 agents working together and all 3 attacks.
- A one-page writeup covering: design, result of each attack, what was left out and why, and the honest AI log.

## Judging Criteria (100 Points)
- Agent teamwork and discovery: 25
- Trust and safety, including the three attacks: 25
- Code quality: 20
- Original thinking in your design (with or without bonus): 15
- Demo and explanation, including the AI log: 15
