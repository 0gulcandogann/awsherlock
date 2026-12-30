# Signing in with Cervus

## Why

Signing in to AWS is where new people stop, and the usual way out is a long-lived key in a plain file. Cervus, by the
same author, keeps keys encrypted and changes roles for each terminal. `/role` tells who can enter a role; Cervus knows
how you enter it. Together somebody signs in, scans and reads the result without leaving the screen or learning a second
program.

**Goal:** choose a way to sign in once, and never have to open Cervus.

**Not in here:** installing Cervus together with AWSherlock, changing AWS, and any page of Cervus that the sign-in does
not need, such as recovery keys or other secrets.

**A failure even if it works:** a secret goes through AWSherlock, or somebody has Cervus who did not ask for it.

## Approaches

1. Show the Cervus names of a role on its page. Small, but it helps only people who have Cervus already.
2. **Two ways to sign in, all inside the screen, Cervus recommended. Chosen by the owner.** Cervus is installed only for
   those who choose it, after a yes.
3. Show the risk of a role in the picker of Cervus. Needs a change of Cervus, and an old scan can mislead there.

Installing both programs for everybody was considered too. A security tool that brings a vault and a background program
unasked loses trust, and Cervus does not run on Windows.

## Design

### The choice

`/scan` without a sign-in, and `/profile`, offer both:

    How do you want to sign in to AWS?

    1  With Cervus, recommended   keys stay encrypted on this computer, no plain files. Beta
    2  With what you have         profiles of the AWS CLI, aws login, the sign-in of your company

- The recommendation stands where Cervus was really run: Linux, also in WSL. On macOS it is offered without the word
  until somebody has run it there. On Windows the line says that it works in WSL.
- "Beta" and "not reviewed independently yet" are always said before a yes to installing.
- A working sign-in is never interrupted by this question. The choice is kept, and `/profile` changes it.

### Using Cervus

- Roles and users come from `config.json` of Cervus, which holds no secrets: name, ARN, region, MFA, confirmation.
  `/profile` lists them below the profiles, and `/profile cervus:audit` chooses one.
- AWSherlock opens a Cervus session of its own, so the role of the person's shell stays as it is. The session ends with
  the program.
- `cervus use` gets the terminal while it asks for a passphrase or a confirmation, as Claude Code does today. It makes MFA
  codes itself. **AWSherlock never sees, asks for or passes on a secret.** Credentials reach the AWS SDK through the profile
  `cervus` and its `credential_process`, as in every other AWS program.
- If the vault locks or the credentials run out, `/scan` says so and offers to open it again.
- AWS keys in the environment do not count, because the SDK is asked for the profile by name. Keys in the AWS files under
  the name `cervus` would win, so AWSherlock then stops and says so.
- The role in use is named beside the account. If the scan shows that this role has strong rights, the page recommends
  one that only reads.

### On the page of a role

    In Cervus on this computer
    –  prod, with MFA each time, asks before switching
    ●  old-prod, without MFA
       cervus role edit old-prod --mfa always --confirm

A red dot only where a role with strong rights is entered without MFA. Names and settings of Cervus are not given to a
model and not written into reports. A kept session has the name of the role that was chosen, as it has the name of any
AWS profile, so that `--resume` can go on with it.

### Installing, in the version after

- After a yes, AWSherlock downloads the release for this system from GitHub, compares it with the SHA-256 that belongs to
  this AWSherlock version, and unpacks it into a folder of its own. A difference stops it. The setup of Cervus then asks
  its own questions in the terminal, before each change.
- Before this ships: Cervus has run on real AWS with MFA and on a real Mac.

## Order

1. v0.28.0: the choice, scanning with a role of an installed Cervus, the page of a role, and the four open items of the
   security checks. Without Cervus the first choice links to its installation.
2. v0.29.0: installing it from the screen and adding the first key.

## Done when

- Without Cervus nothing else changes, and every existing way to sign in still works.
- In WSL somebody with Cervus gets from an empty page to the findings with a number and a passphrase.
- Tests use a stand-in for Cervus and check that no secret passes through AWSherlock. One trial uses the real Cervus with
  a fake AWS in WSL, and one the live account, reading only.
