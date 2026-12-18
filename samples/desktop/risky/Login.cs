using System.Diagnostics;
using System.IO;
using System.Net;
using System.Windows.Forms;

public class Login : Form
{
    TextBox user, password, target;

    void btnLogin_Click(object s, System.EventArgs e)
    {
        if (password.Text == "PandaTestPass1") { }
        Properties.Settings.Default.Password = password.Text;
        Clipboard.SetText(password.Text);
        var name = target.Text;
        Process.Start("cmd.exe", "/c ping " + name);
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;
        File.SetAccessControl("data", new FileSystemAccessRule("Everyone", FileSystemRights.FullControl, AccessControlType.Allow));
    }
}
