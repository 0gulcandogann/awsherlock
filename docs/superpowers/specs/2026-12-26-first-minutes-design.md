# The first minutes

## Why

Other people should use AWSherlock. Today somebody who installs it without an AWS sign-in sees nothing: `/scan`
says that no region is set, then that the "SDK credential chain" has to be configured. The demo is not in the
package, so it needs a clone of the repository. Somebody with an account gets a list and 30 commands, and no word on
where to begin.

**Goal:** from the installed program to the first useful insight in a minute, without AWS, Git or an AI plan.

**Not in here:** a setup wizard, a page in the browser, new checks, and any measuring of what people do. A security
tool does not watch its users.

## Approaches

1. **The demo in the program, and no dead ends. Chosen.** Helps everybody at once, and live demos use the same
   command. Signing in to AWS stays with the person.
2. A guided setup of profile, region and permissions. Helps people with an account most, is larger, and does nothing
   for those without one. It can follow.
3. A page in the browser. One click from a post, but a second product to maintain, and a copy instead of the tool.

## Design

### `/demo`, and `awsherlock --demo`

- Opens the example account with its findings, its workflow files and its load measurements in one step. After it,
  `/leads`, `/cicd`, `/load`, `/fix 3`, `/evidence 1` and `/report` work without a path.
- The first line says that this is an example, that AWS is not asked and that it costs nothing. The scope below the
  prompt says `example account`.
- `/scan` in the demo says how to get to the own account. `/profile` leaves the demo.
- Nothing of it is noted for `/history` or kept as a session, unless somebody asks a model about it, as with `/open`.
- The files stay in `examples/`, so older pages and posts keep working. The build copies them into the package.
- `uvx awsherlock --demo` is the one line for posts: nothing is installed for good.

### The opening page

`/demo an example account`, `/scan your own` and `/help`. With kept sessions `/resume` takes the place of `/help`.

### No dead ends

- **No region:** `/scan` opens the menu with the regions. Choosing one goes on with the scan.
- **Not signed in, expired or SSO ended:** the message names the command to type in another terminal, for the profile
  that is chosen, and says that `/scan` can be typed again after it. Without the AWS CLI it links to its installation.
  It also names `/demo`.
- **Denied:** says which AWS managed policies are needed.

### Start here

After every scan, `/open` and `/demo`, above the list:

```text
Start here
example-webhook-handler has an address without a sign-in and runs as example-webhook-role, a broad role.
/leads shows why     /fix shows how to close it
```

- The first lead if there is one, in one sentence for each of the patterns. Otherwise the worst finding that is not
  accepted. Without findings the box is left out.
- It says what the scan read, and never that somebody can get in.

### README

"Try it" begins with `uvx awsherlock --demo` and the picture. The clone is gone from the first steps.

## Done when

- In a real terminal on Linux, macOS and Windows, the installed package without the repository, AWS or a model shows a
  lead and its correction after `awsherlock --demo`.
- None of the messages above ends without a next step.
- The JSON of `scan` and `cicd`, and their exit codes, are unchanged.

## My calls

- One release, v0.24.0.
- The sentences of "Start here" are written by hand for each pattern and not by a model, so they cost nothing.
