"""Fill the HTML pages. The template engine is loaded with the first page, not with the program."""


def fill(name: str, **values: object) -> str:
    """Everything put into a page is escaped, and a missing value is an error."""
    from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

    environment = Environment(
        loader=PackageLoader("awsherlock", "templates"),
        autoescape=select_autoescape(default=True),
        undefined=StrictUndefined,
    )
    return environment.get_template(name).render(**values)
