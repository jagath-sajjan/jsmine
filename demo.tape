# VHS tape file to record a terminal demo GIF for README.md.
# Run: vhs demo.tape
# Docs: https://github.com/charmbracelet/vhs

Output docs/assets/demo.gif

Require jsmine

Set Shell "bash"
Set FontSize 14
Set Width 1200
Set Height 680
Set Theme "Catppuccin Mocha"
Set Padding 16
Set TypingSpeed 45ms

Type "jsmine version"
Enter
Sleep 1s

Type "jsmine rules list | head -n 12"
Enter
Sleep 2s

Type "jsmine scan -u http://127.0.0.1:8000 -f text --only endpoints"
Enter
Sleep 2.5s

Type "jsmine scan -u http://127.0.0.1:8000 -f md | head -n 22"
Enter
Sleep 2.5s

Type "jsmine scan -u http://127.0.0.1:8000 --export ffuf | head -n 10"
Enter
Sleep 2s

Type "jsmine scan -u http://127.0.0.1:8000 --tui"
Enter
Sleep 2s
Type "2"
Sleep 1.5s
Type "3"
Sleep 1.5s
Type "q"
Sleep 1s
