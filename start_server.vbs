' Starts the SNMK server with a HIDDEN console window.
'
' Why not pythonw.exe?  A GUI subsystem parent has no console, so every
' console child it spawns (nuclei, nmap, git, ...) gets its own visible
' console window.  Running python.exe behind a hidden console lets all
' children inherit that hidden console instead.
Set shell = CreateObject("WScript.Shell")
shell.CurrentDirectory = "E:\SNMK"
shell.Run """E:\SNMK\venv\Scripts\python.exe"" ""E:\SNMK\start_server.pyw""", 0, False
