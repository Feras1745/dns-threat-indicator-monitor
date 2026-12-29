"""Checks on the screen code: text from a file must never turn into a link or a picture."""
from streamlit.testing.v1 import AppTest


def _why_box():
    import pandas as pd

    import app

    app.show_why({"xai_path": "Fixed rule", "xai_nodes": [], "counterfactual": "",
                  "source": "![x](https://picture.example/p.png) [a](https://link.example)",
                  "confidence": "High", "severity": "High", "date": ""}, pd.DataFrame())


def test_the_source_of_a_listed_domain_is_shown_as_plain_text():
    screen = AppTest.from_function(_why_box, default_timeout=60).run()
    assert not screen.exception
    assert any("https://picture.example/p.png" in item.value for item in screen.text)
    assert not any(".example" in item.value for item in screen.markdown)
