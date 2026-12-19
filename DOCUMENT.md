# Auto Sudo Document


## Dependency
- [SharedCppLib2](https://github.com/Tianming-Wu/SharedCppLib2)

To build the project yourself, you should follow the instructions in SharedCppLib2/doc/cmake to build and install SharedCppLib2.


## Command Line Usage

```bash
AutoSudo --help       # Show help message

AutoSudo --admin cmd.exe    # Run cmd.exe with administrator privileges
AutoSudo --system notepad.exe # Run notepad.exe with system privileges
AutoSudo --user powershell.exe # Run powershell.exe with user privileges

AutoSudo cmd.exe # Default permission level is admin.
```

Check [AutoSudoW](#AutoSudoW) for usage in non-command-line environments.

>[!NOTE]
>The order of arguments do matter. The privilage level should be placed directly before the executable, and whatever after the level flag is considered as the command line of the executable. If you do need to use `--debug`, it must be placed before the level flag and the executable.
>
> For example, `AutoSudo --debug --admin cmd.exe` is correct, while `AutoSudo --admin --debug cmd.exe` is incorrect, and the command line will be `--debug cmd.exe`, which will not work.
>
> Also, that is to say the command line can be inputed directly without wrapping it up with quotes. So autosudo acts like a package command, where you can put AutoSudo directly in front of the original command line and it will work.

The program path is translated to an absolute path before sending to the service. So the command is searched under these directories in order:
- Current working directory
- Directories in PATH environment variable

An exception is when the program is passed in by full path with quotes. In this case the search will not happen, nor the existance will be verified.

The process is then started within the **same** context as the scope AutoSudo is ran with. The "context" includes the running path, and the environment variables.

The service evaluates each request against the rules in `rules.db`. If a request needs confirmation, your decision applies only to that request. Use AutoSudoGUI to manage persistent rules. Only the first matching root decides the outcome. A node with children requires its own condition and at least one matching child branch. In recovery mode the service requests confirmation until an administrator reviews and restores the policy.

A full-path rule matches the path even if the file changes. A SHA-256 rule checks file contents. After an update, the new executable may no longer match that rule.

In current version of AutoSudo (Command Line Version), the started process is automatically forwarded to the current terminal. It works like sudo.

>[!WARNING]
> An elevated process that shares a console may receive input from less privileged processes. Path and hash rules do not restrict command-line arguments. Avoid automatically approving command interpreters and script engines such as cmd.exe and PowerShell.

## Service Management

### Install

Follow [BUILD.md](BUILD.md) to select a publisher, stage the five executables in the protected AutoSudo directory under Program Files and register the service. An existing service must be stopped and unregistered before replacement. Uninstalling preserves the encrypted policy and the machine-local key.

### Uninstall

To uninstall the service, run the following command in an elevated command prompt (Run as administrator):

```bash
AutoSudo --uninstall
```

### Start

To start the service, run the following command in an elevated command prompt (Run as administrator):

```bash
AutoSudo --start
```

### Stop

To stop the service, run the following command in an elevated command prompt (Run as administrator):

```bash
AutoSudo --stop
```

### Status

Status is currently not supported, but it is a planned feature. The query command is expected to be:

```bash
AutoSudo --status
```

The return is expected to contain following information:
- Whether the service is running
- The PID of the service process
- The number of processed requests since last time the service is started (approved/auto approved/all)
- The system memory usage of the service process



## AutoSudoW

AutoSudoW is a non-command-line version of AutoSudo. It is designed for the use case when user starts the request by a shortcut or a GUI application. This prevents user from seeing the console window popup during the request.

The commandline works exactly the same as AutoSudo.
