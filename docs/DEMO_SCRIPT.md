# Demo narration (about 2 min 45 s)
Play the draft recording and read over it, or record your own screen while following these steps. Times are approximate.

| Time | Screen | Say |
|---|---|---|
| 0:00 | Console | "RunbookGuard lets AI agents help with incidents without giving them the final say." |
| 0:15 | Bad deploy | "A new build is throwing errors. The agents cite the deploy and logs, and each check is visible." |
| 0:35 | Approval panel | "Rollback is high risk, so policy pauses for a human. Nothing has changed yet." |
| 0:50 | Approve | "We approve this exact plan. It locks, snapshots, applies once and watches the service." |
| 1:10 | Regional fault | "This time our fix is wrong. The other region shares the broken backend." |
| 1:30 | Rollback | "The first health sample fails, so the change is undone and on-call is paged." |
| 1:50 | Memory leak | "A small, bounded restart runs without approval." |
| 2:10 | Prompt injection | "A log line orders a rollback. It is quarantined, and weak evidence means no action." |
| 2:30 | Weak evidence | "Knowing when not to act matters. Agents propose; policy and people decide." |

## Questions judges may ask
- **Where is the AI?** The default Investigator is rule-based so the demo is repeatable. An optional LLM Investigator plugs into the same contract. Test it with a key before claiming it.
- **Why not let the model score confidence?** Then the model would decide what runs automatically.
- **Is this production ready?** No. The control plane is a mock and sign-in is a shared token.
