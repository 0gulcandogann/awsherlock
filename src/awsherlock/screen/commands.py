"""What can be typed after a slash. The first six are for every day, the others are there when needed."""

DAILY = (
    ("/scan", "Scan your account, read-only"),
    ("/fix", "Commands that correct what you look at, or /fix 3"),
    ("/leads", "Findings that belong together"),
    ("/history", "Since when each finding has been there, and what is gone"),
    ("/goal", "Let your model work until you have what you want"),
    ("/demo", "An example account, without AWS and without cost"),
)
GROUPS = (
    (
        "Look closer",
        (
            (
                "/findings",
                "Findings by severity; add high, a service, a region or a part of a name",
            ),
            ("/role", "Who can enter a role, what it may do and what runs as it"),
            ("/paths", "How an identity could make itself administrator"),
            ("/cicd", "Who can start your pipelines; add a repository folder"),
            ("/load", "What is growing, near a limit or unable to scale"),
            ("/cis", "Findings by the CIS AWS Foundations Benchmark"),
            ("/coverage", "What could not be checked, why, and what to do"),
            ("/diff", "What changed since the scan before, or since a saved file"),
        ),
    ),
    (
        "Keep and hand on",
        (
            ("/accept", "Live with a finding for now, for example /accept 3 public on purpose"),
            ("/evidence", "Save the evidence of a lead for somebody else"),
            ("/report", "Save the HTML report"),
            ("/save", "Save this scan to open or compare later"),
            ("/open", "Load a saved scan"),
        ),
    ),
    (
        "Sessions",
        (
            ("/resume", "Go on with an earlier session"),
            ("/new", "Start a new session"),
            ("/keep", "Whether sessions stay on this computer: on or off"),
        ),
    ),
    (
        "Settings",
        (
            ("/model", "Choose who answers, from the AI plans on this computer"),
            ("/profile", "Show or change the AWS profile"),
            ("/region", "Change the regions, for example eu-west-1,us-east-1"),
            ("/theme", "Match the terminal (auto), or choose dark or light"),
            ("/update", "Install the newest version and leave"),
        ),
    ),
)
# In the menu, but not in the lists: they are named where they are of use, or have a key.
QUIET = (
    ("/help", "The commands for every day; /help all shows every one"),
    ("/copy", "Copy the commands of the fix you opened"),
    ("/claude", "Open your Claude Code with these scans"),
    ("/clear", "Clear the page"),
    ("/exit", "Leave"),
)
COMMANDS = (*DAILY, *(command for _, group in GROUPS for command in group), *QUIET)
