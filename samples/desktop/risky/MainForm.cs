using System.Net.Http;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using Sentry;

public class MainForm : Form
{
    [DllImport("pandahelper.dll")]
    static extern void Help();

    void Send()
    {
        new HttpClient().GetAsync("https://collect.pandatest.io/v1/usage");
    }
}
