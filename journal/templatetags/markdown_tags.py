from django import template
from django.utils.safestring import mark_safe
from markdown_it import MarkdownIt

register = template.Library()

# "js-default" leaves raw HTML switched off and refuses javascript: links, so a
# pasted payload stays on the page as text. "breaks" keeps your line breaks.
renderer = MarkdownIt("js-default", {"breaks": True})


@register.filter
def markdown(text):
    return mark_safe(renderer.render(text or ""))
