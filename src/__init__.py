import os
import sys
from pathlib import Path

current_file_path = Path(__file__).resolve()
current_dir = current_file_path.parent
JS_SCRIPT_PATH = current_dir / 'javascript'

# Windows startup binds the explicitly validated portable Node runtime.
# Do not discover/install Node or mutate PATH merely by importing src.
if os.name != 'nt':
    from .initializer import check_node

    execute_dir = os.path.split(os.path.realpath(sys.argv[0]))[0]
    node_execute_dir = Path(execute_dir) / 'node'
    current_env_path = os.environ.get('PATH')
    os.environ['PATH'] = str(node_execute_dir) + os.pathsep + current_env_path
    check_node()
