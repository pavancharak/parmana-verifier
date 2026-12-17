# Chapter 3: The marketing site (`parmana-site`)


### 3.1 What was asked

A long rebuild brief, then a series of short instructions:
- Audit the existing repository, then rebuild the site to the brief.
- "Del3te existing site": asked which of three options was meant. The answer was option 3: remove only the pages the brief supersedes.
- "Only positioning wording": apply the brief's positioning wording only.
- "Clean interface imp links footer navbar": trim the navigation and footer to the essential links.
- "Stripe. Standard": raise visual quality to a Stripe-level standard.
- Then, one at a time: the homepage hero diagram, the refund demo, the "How it works" walkthrough, the Developers page, the contact form, a visual pass, and hero visuals on the inner pages.

### 3.2 What changed

- **Positioning.** The headline is "Keep business authority intact when AI acts for your business." The category is "Authority enforcement infrastructure for autonomous AI systems." The tagline is "Provable AI execution." All wording comes from one file, `app/lib/positioning.ts`.
- **Navigation.** The top navigation is Platform, How it works, Solutions, Security, Developers. The footer's Product and Company groups and the external links were trimmed. The footer "Book a call" item was removed.
- **Solutions.** A hub at `/solutions` with fintech, enterprise and regulated segments. Four workflow pages under `/solutions/workflows/`.
- **Security.** Moved from `/evidence` to `/security`.
- **Removed.** `/use-cases` and `/evidence` were removed. Permanent redirects point the old addresses to their new places (`next.config.ts`).
- **Hero visuals.** A static, server-rendered diagram on the homepage. The animated dot was removed because it was misaligned.
- **Refund demo.** A client component with three presets (₹3,000, ₹5,000, ₹50,000), a slider, nine steps, a decision (Authorized or Rejected), an execution status (Executed once or Blocked), and a verification status. It computes a SHA-256 of a canonical record in the browser and labels it "Demonstration". It holds no signing key.
- **How it works.** Seven steps, with technical detail in collapsible sections.
- **Developers.** Four stages (Understand, Integrate, Test, Verify) with command blocks. A claim about the connectors readme was removed because it could not be verified.
- **Contact form.** A client component with a server route. The route validates input (422 on errors), ignores submissions with a filled honeypot field (200, nothing forwarded), and returns 503 when no destination is configured. It forwards to `CONTACT_WEBHOOK_URL` when that variable is set. Until it is set, the form says the message was not sent. The variable has not been set.

### 3.3 Checks run

- Typecheck, lint and build passed at each change.
- A route-by-route overflow check at 1440, 1024 and 390 pixels found no horizontal overflow after the fixes. The only console message was the expected 404.
- The refund demo was tested at ₹3,000 (Authorized, Executed once, verified), ₹5,000 (same) and ₹50,000 (Rejected, Blocked, verified). No console errors.
- The contact route was tested with an empty form (five errors, no request sent), no webhook configured (503), a working mock webhook (success), a failing webhook (failure message), a honeypot submission (200, nothing forwarded) and a bad email (422).

### 3.4 Open for the site

- A full visual review of each page was not done.
- The security page and README still say "Ed25519" in places. A proposed change to say the default is classical and hybrid is opt-in was not applied, pending confirmation.
- The Developers page's external documentation links were not re-verified.
- The branch is not merged. The owner has not asked for a PR.
