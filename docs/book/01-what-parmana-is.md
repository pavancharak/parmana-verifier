# Chapter 1: What Parmana is


Parmana checks each action an AI agent proposes against the authority an institution has delegated, before the action runs. It records the decision and the outcome in a signed form that anyone can verify offline. Sources: parmana-core `README.md` and `docs/dev/ARCHITECTURE.md`.

The flow has four stages: declared (the institution writes its authority as versioned rules), authorized (each action is checked against the rules, and some need a signed human approval), executed (only permitted actions are released, through a gateway that holds the connector credentials), and proven (a signed record that anyone can verify).

The verifier is a separate, offline program. It checks the signed records. It does not run actions and does not need to trust Parmana's servers.
