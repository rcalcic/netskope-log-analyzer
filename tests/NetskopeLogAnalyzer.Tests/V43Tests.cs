using System.Text;
using NetskopeLogAnalyzer.Core;
using Xunit;

namespace NetskopeLogAnalyzer.Tests;

/// <summary>4.3: software relevante reconhecido pela lista de processos (dados sintéticos).</summary>
public class V43Tests
{
    [Fact]
    public void SoftwareDetectedFromProcessList()
    {
        var ps = new StringBuilder();
        ps.AppendLine("USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND");
        ps.AppendLine("root           1  0.5  0.1  24996 15780 ?        Ss   08:00   1:00 /sbin/init splash");
        ps.AppendLine("root         100 20.0  2.0 100000 167772 ?       Sl   08:00  60:00 /opt/CrowdStrike/falcond");
        ps.AppendLine("root         101  5.0  1.0 100000 83886 ?        Sl   08:00  10:00 falcon-sensor-bpf");
        ps.AppendLine("root         200  0.1  0.5 100000 41943 ?        Ssl  08:00   0:30 /opt/forticlient/fctsched");
        ps.AppendLine("root         300  1.0  1.0 100000 83886 ?        Ssl  08:00   2:00 /usr/bin/dockerd -H fd://");
        ps.AppendLine("root         400  0.1  0.2 100000 16777 ?        Ss   08:00   0:10 /usr/sbin/sssd -i");
        ps.AppendLine("user         500 10.0 10.0 100000 838860 ?       Sl   08:00  20:00 /opt/google/chrome/chrome");
        ps.AppendLine("user         501  3.0  3.0 100000 251658 ?       Sl   08:00   5:00 /usr/bin/teams-for-linux");
        ps.AppendLine("user         600  0.0  0.1 100000 8388 ?         S    08:00   0:00 /usr/bin/editor-qualquer");
        var r = new Analyzer().AnalyzeItems(new[] { new SourceItem("network-state.log", Encoding.UTF8.GetBytes(ps.ToString())) });
        var names = r.Software.Select(s => s.Name).ToList();
        Assert.Contains("CrowdStrike Falcon", names);
        Assert.Contains("FortiClient", names);
        Assert.Contains("Docker", names);
        Assert.Contains("SSSD (Active Directory/LDAP)", names);
        Assert.Contains("Google Chrome", names);
        Assert.Contains("Microsoft Teams", names);
        Assert.DoesNotContain(names, n => n.Contains("editor"));
        var cs = r.Software.Single(s => s.Name == "CrowdStrike Falcon");
        Assert.Equal(SoftwareCatalog.Security, cs.Category);
        Assert.Equal(2, cs.Instances);
        Assert.True(cs.CpuSharePct > 70);              // 70 de ~98,7 min de CPU
        Assert.Contains("## Software relevante na máquina", Report.ToMarkdown(r));
    }
}
