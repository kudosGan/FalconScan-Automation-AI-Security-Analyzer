// Panda Test ASP.NET app - RISKY example. Made up for testing Falcon Scan; every value is fake. Do not run it.
using System.Diagnostics;
using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using System.Xml;
using Microsoft.AspNetCore.Mvc;
using Newtonsoft.Json;

[ApiController]
public class ShopController : ControllerBase
{
    private readonly ILogger<ShopController> _logger;

    [HttpGet("/download")]
    public IActionResult Download([FromQuery] string file)
    {
        var path = Path.Combine("/srv/panda/files", file);
        return PhysicalFile(path, "application/octet-stream");
    }

    [HttpGet("/go")]
    public IActionResult Go(string next)
    {
        var target = next;
        return Redirect(target);
    }

    [HttpPost("/restore")]
    public object Restore()
    {
        var formatter = new BinaryFormatter();
        return formatter.Deserialize(Request.Body);
    }

    [HttpPost("/typed")]
    public object Typed([FromBody] string json)
    {
        return JsonConvert.DeserializeObject(json, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All });
    }

    [HttpPost("/import")]
    public string Import([FromBody] string xml)
    {
        var doc = new XmlDocument { XmlResolver = new XmlUrlResolver() };
        doc.LoadXml(xml);
        return doc.OuterXml;
    }

    [HttpPost("/signup")]
    [IgnoreAntiforgeryToken]
    public string Signup([FromForm] string password)
    {
        _logger.LogInformation("new signup with password {Password}", password);
        using var md5 = MD5.Create();
        var key = new Rfc2898DeriveBytes(password, new byte[8]);
        var des = new DESCryptoServiceProvider();
        return Convert.ToBase64String(md5.ComputeHash(System.Text.Encoding.UTF8.GetBytes(password)));
    }

    [HttpPost("/reset")]
    public string Reset()
    {
        var resetToken = new Random().Next(100000, 999999);
        return resetToken.ToString();
    }

    [HttpPost("/report")]
    public void Report()
    {
        var host = "db.panda-test.example.invalid";
        Process.Start(new ProcessStartInfo { FileName = "cmd.exe", Arguments = "/c pg_dump -h " + host });
    }
}
