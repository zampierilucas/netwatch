# VHS script for netwatch demo GIF.
# Regenerate with: vhs demo.tape

Output assets/demo.gif

Set FontSize 13
Set Width 1800
Set Height 700
Set Theme "Catppuccin Mocha"
Set TypingSpeed 50ms
Set PlaybackSpeed 1.0

Type "python3 netwatch.py --demo"
Sleep 500ms
Enter
Sleep 22s
Type "q"
Sleep 500ms
