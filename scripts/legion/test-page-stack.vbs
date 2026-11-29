' Runs the dialtone.earth test page stack hidden at logon (see C:\Users\timca\agy-jobs\real-test-page\stack.ps1).
CreateObject("WScript.Shell").Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""C:\Users\timca\agy-jobs\real-test-page\stack.ps1""", 0, False
