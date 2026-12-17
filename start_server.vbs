' Starts the SNMK server with a HIDDEN console window.
'
' Why not pythonw.exe?  A GUI subsystem parent has no console, so every
' console child it spawns (nuclei, nmap, git, ...) gets its own visible
' console window.  Running python.exe behind a hidden console lets all
' children inherit that hidden console instead.
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
root = fso.GetParentFolderName(WScript.ScriptFullName)
shell.CurrentDirectory = root
pythonPath = root & "\venv\Scripts\python.exe"
If Not fso.FileExists(pythonPath) Then pythonPath = "python"
command = """" & pythonPath & """" & " " & """" & root & "\start_server.pyw" & """"
shell.Run command, 0, False
