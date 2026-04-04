# Nexx32Lib

Nexx32Lib is a high-performance byte scanning library designed for fast and efficient pattern matching in large data streams. It is optimized for speed, flexibility, and minimal overhead, making it suitable for advanced memory scanning and pattern detection use cases.

---

## Overview

Nexx32Lib enables developers to search for byte patterns, signatures, and hex sequences quickly within large buffers or files. It supports wildcard-based matching and provides a simple API for integrating advanced scanning capabilities into Windows applications.

---

## Features

* Fast and efficient byte pattern scanning
* Optimized for large memory regions
* Supports wildcard and flexible pattern matching
* Lightweight and easy to integrate
* Async-based implementation for better performance
* Easy-to-use memory read/write functions (Int, Float, Bytes, Strings)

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

Initialize and attach to a process:

```csharp
private nexx32 nexx = new nexx32();

public void ConnectToGame()
{
    // Pass an array of potential process names
    bool isAttached = nexx.getTask(new string[] { "game_process", "HD-Player" });
    
    if (isAttached)
    {
        Console.WriteLine("Successfully attached to process.");
    }
    else
    {
        Console.WriteLine("Failed to find process.");
    }
}
```

---

## Usage Examples

### Async Pattern Scanning (AOB Scan)

Scan the memory for a specific byte pattern containing wildcards:

```csharp
public async Task ScanMemoryAsync()
{
    string pattern = "A1 ?? ?? ?? ?? 8B 0D ?? ?? ?? ?? 8B 15";
    IEnumerable<long> addresses = await nexx.ReadMemory(pattern);

    foreach (long addr in addresses)
    {
        Console.WriteLine($"Found pattern at: 0x{addr:X}");
    }
}
```

### Reading and Writing Memory (Primitives)

```csharp
public void UpdatePlayerHealth(long healthAddress)
{
    // Read current health (integer)
    int currentHealth = nexx.ReadInt(healthAddress);
    
    if (currentHealth < 100)
    {
        // Write new health value
        nexx.WriteMemory(healthAddress, 100);
    }
}
```

### Writing Bytes Directly

```csharp
public void PatchInstructions(long address)
{
    // Overwrite memory with raw hex bytes (e.g., NOP instructions)
    bool success = nexx.WriteMemory(address, "90 90 90 90 90");
}
```

---

## API Overview

| Method                                      | Description                                              |
| ------------------------------------------- | -------------------------------------------------------- |
| `getTask(string[] processNames)`            | Attaches to the target process by name                   |
| `ReadMemory(string bytePattern)`            | Asynchronously scans for a byte pattern (AOB/Signature)  |
| `WriteMemory(long address, string bytes)`   | Writes a hexadecimal byte pattern string to an address   |
| `WriteMemory(long address, int value)`      | Writes an integer value to an address                    |
| `ReadInt(long address)`                     | Reads a 32-bit integer from memory                       |
| `ReadFloat(long address)`                   | Reads a floating-point value from memory                 |
| `ReadString(long address, int size)`        | Reads a string of specified size from memory             |
| `ReadAddress(string code, long length)`     | Reads bytes using pointer paths (e.g. "base+0x20")       |

---

## Performance

Nexx32Lib is designed with performance in mind:

* Optimized scanning algorithms utilizing multi-threading
* Background caching of readable memory regions
* Async execution for non-blocking UI operations
* Suitable for large-scale and continuous memory scanning

---

## Requirements

* .NET Framework / .NET Core
* Windows environment (relies on kernel32.dll for Windows API memory functions)
* Administrative privileges (needed for `OpenProcess` depending on the target process)

---

## Contributing

1. Fork the repository
2. Create a new branch for your feature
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
