import subprocess, sys
from pathlib import Path
base=Path(__file__).resolve().parent
subprocess.run([sys.executable,'-m','streamlit','run',str(base/'app.py'),'--server.address=127.0.0.1','--server.maxUploadSize=10','--browser.gatherUsageStats=false'],cwd=base,check=True)
