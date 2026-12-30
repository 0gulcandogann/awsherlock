# A walkthrough in ten minutes

Everything here runs on the example account that comes with the program: no AWS account, no model, no cost. It suits a
live demo or a first look on your own. The account is invented, the output is not.

```bash
uvx awsherlock
```

Or `pipx install awsherlock`, then `awsherlock`.

Before an audience: make the terminal at least 150 columns wide, choose `/theme dark` or `/theme light`
for the room, and go through it once. `/new` brings back an empty first page. If you have kept sessions of
a real account, leave out part 8: the list shows your own questions and profile names.

## 1. A list is not an answer

```text
/demo
```

Eight findings, four of them high. Every scanner gives you a list like this one. The box above it says where to
begin, and the next part shows why.

## 2. Two findings, one role

```text
/leads
1
```

A function with a public URL and a role with `AdministratorAccess` are the same story: the function runs as
that role. The page says what was observed, what is inferred and what nobody knows yet. It does not claim
an attack.

## 3. The same role again

```text
/cicd
1
```

A GitHub workflow runs the code of any pull request, and it enters `example-webhook-role`. So there is a
second way to the same administrator, and it begins outside of AWS. Only the workflow file was read.

## 4. And it is busy

```text
/load
```

The function behind the URL refused 16,060 requests in seven days and reached its limit. Whoever corrects
the role should know that something runs there. In a real account these numbers come from CloudWatch.

## 5. All of it on one page

```text
/role example-webhook-role
```

The scan, the workflow file and the load each knew a part. Here they meet: two ways from outside, an administrator, and
sixteen thousand refused requests. The red dots begin outside. The first sentence says what helps for every way in.

## 6. Correct what the three have in common

```text
/fix 1
/copy
```

The commands detach the policy, with a look at what uses the role first and a way back after. `/copy` puts
them on the clipboard. AWSherlock runs none of them.

## 7. What else is known

```text
/cis
/coverage
/report walkthrough.html
```

`/cis` arranges the findings by a benchmark. Open means that nobody looked, and it never counts as passed.
`/coverage` says what could not be read, why, and which permission is missing. The report is one HTML file
that works offline.

## 8. Go on tomorrow

```text
/keep on
/new
/resume 1
```

`/new` is an empty page, and `/resume 1` brings the findings back. After closing the program,
`awsherlock --resume` lists the sessions. Without a yes nothing is kept, and `/keep off` deletes everything that was.

## With your own account

```text
/profile YOUR-PROFILE
/scan
/leads
```

Account IDs, resource names and addresses are on the screen, so think of that before you share it. Use an
identity that can only read, with `SecurityAudit` and `CloudWatchReadOnlyAccess`.

## With questions

`/model` lists the AI plans on your computer. Then ask in your own words, for example "What should I correct
first, and why?". The answer names the findings it relies on, and AWSherlock checks that they exist. What
you ask about goes to the model you chose, and it counts against your plan or is billed.

With `/model claude` the question opens Claude Code. Type `/exit` there when it has answered, and the answer
is on AWSherlock's page. Try it once before you show it: in a new folder Claude Code first asks whether you
trust it.

## If somebody asks

- **Does it change anything?** No. Every request to AWS reads.
- **Is it a replacement for Prowler or Security Hub?** No. They check much more. This is for what comes
  after the list.
- **Does a lead prove that somebody can get in?** No. It is a reason to look there first.
