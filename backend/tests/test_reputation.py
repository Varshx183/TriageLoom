from phishing import analyze


def test_permitted_local_data(s):
    assert "lab://synthetic-reputation" in str(
        analyze(s, "https://lab1.example/path").data["reputation"]
    )
    assert "Unknown" in analyze(s, "https://other.example/").data["reputation"]
