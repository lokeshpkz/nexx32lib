# Nexx32Lib

Nexx32Lib is a high-performance byte scanning library designed for fast and efficient pattern matching in large data streams. It is optimized for speed, flexibility, and minimal overhead, making it suitable for advanced memory scanning and pattern detection use cases.

---

## Overview

Nexx32Lib enables developers to search for byte patterns, signatures, and hex sequences quickly within large buffers or files. It supports wildcard-based matching and provides a simple API for integrating advanced scanning capabilities into applications.

---

## Features

* Fast and efficient byte pattern scanning
* Optimized for large memory regions and files
* Supports wildcard and flexible pattern matching
* Lightweight and easy to integrate
* Async-based implementation for better performance
* Suitable for real-time applications

---

## Installation

### Using Visual Studio (NuGet Package Manager)

1. Open your project in Visual Studio
2. Right-click on the project in Solution Explorer
3. Click Manage NuGet Packages
4. Search for `Nexx32Lib`
5. Click Install

### Using NuGet CLI

```bash
nuget install Nexx32Lib
```

---

## Getting Started

Import the library:

```csharp
using Aimguard;
```

Initialize:

```csharp
private nexx32 nexx = new nexx32();

public Form1()
{
    InitializeComponent();

    nexx32.LabelUpdated += (text) =>
    {
        if (st.InvokeRequired)
        {
            st.Invoke((MethodInvoker)(() => st.Text = text));
        }
        else
        {
            st.Text = text;
        }
    };
}
```

---

## Usage Examples

### Aimbot Example

```csharp
private async void checkBox2_CheckedChanged(object sender, EventArgs e)
{
    if (checkBox2.Checked)
    {
        await nexx.EnableAimbot(AoB, readOffset, writeOffset);
    }
    else
    {
        nexx.DisableAimbot(writeOffset);
    }
}
```

### Alternative Aimbot Example

```csharp
private async void checkBox2_CheckedChanged(object sender, EventArgs e)
{
    if (checkBox2.Checked)
    {
        await nexx.EnableAimbot(Patterns.ScanPatterns[9], 0xd2, 0x9e);
    }
    else
    {
        nexx.DisableAimbot(0x9e);
    }
}
```

---

### Enable / Disable Functions

```csharp
private async void checkBox1_CheckedChanged(object sender, EventArgs e)
{
    if (checkBox1.Checked)
    {
        await nexx.EnableFunction(
            Patterns.ScanPatterns[0],
            Patterns.ReplacePatterns[0]
        );
    }
    else
    {
        await nexx.DisableFunction(
            Patterns.ScanPatterns[0],
            Patterns.ReplacePatterns[0]
        );
    }
}
```

---

## API Overview

| Method                                         | Description                                 |
| ---------------------------------------------- | ------------------------------------------- |
| EnableAimbot(pattern, readOffset, writeOffset) | Enables aimbot using pattern scanning       |
| DisableAimbot(writeOffset)                     | Disables aimbot                             |
| EnableFunction(scanPattern, replacePattern)    | Enables a feature using pattern replacement |
| DisableFunction(scanPattern, replacePattern)   | Disables the feature                        |
| LabelUpdated                                   | Event for UI updates                        |

---

## Performance

Nexx32Lib is designed with performance in mind:

* Optimized scanning algorithms
* Low memory overhead
* Async execution for non-blocking operations
* Suitable for large-scale scanning

---

## Use Cases

* Memory scanning tools
* Game modding utilities
* Reverse engineering tools
* Signature detection systems
* Binary analysis

---

## Requirements

* .NET Framework / .NET Core
* Windows environment recommended

---

## Contributing

1. Fork the repository
2. Create a new branch
3. Make your changes
4. Submit a pull request

---

## Support and Community

* YouTube: https://www.youtube.com/@hybridkodr
* GitHub: https://github.com/lokeshxh
* Discord: https://discord.com/invite/ZzDhKgACbh

---

## License

This project is licensed under the MIT License.

---

## Author

Lokesh Prajapat
