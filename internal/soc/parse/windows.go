package parse

import (
	"encoding/xml"
	"strings"

	"github.com/rahuljoshua77/tameng/internal/soc/event"
)

// channels maps Windows channels to the service names of Sigma.
var channels = map[string]string{
	"Security":                             "security",
	"System":                               "system",
	"Application":                          "application",
	"Microsoft-Windows-Sysmon/Operational": "sysmon",
	"Microsoft-Windows-PowerShell/Operational":                               "powershell",
	"Windows PowerShell":                                                     "powershell-classic",
	"Microsoft-Windows-Windows Defender/Operational":                         "windefend",
	"Microsoft-Windows-TaskScheduler/Operational":                            "taskscheduler",
	"Microsoft-Windows-WMI-Activity/Operational":                             "wmi",
	"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational":     "terminalservices-localsessionmanager",
	"Microsoft-Windows-Windows Firewall With Advanced Security/Firewall":     "firewall-as",
	"Microsoft-Windows-DNS-Client/Operational":                               "dns-client",
	"Microsoft-Windows-AppLocker/EXE and DLL":                                "applocker",
	"Microsoft-Windows-CodeIntegrity/Operational":                            "codeintegrity-operational",
	"Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational": "terminalservices-remoteconnectionmanager",
}

type winXML struct {
	XMLName xml.Name `xml:"Event"`
	System  struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		}
		EventID     string
		Level       string
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		}
		EventRecordID string
		Channel       string
		Computer      string
	}
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		}
	}
	UserData struct {
		Inner string `xml:",innerxml"`
	}
}

func windows(in *Input) (*event.Event, bool, error) {
	data := map[string]string{}
	var id, channel, provider, computer, at, record string
	switch {
	case strings.HasPrefix(in.Data, "<Event ") || strings.HasPrefix(in.Data, "<Event>"):
		var x winXML
		if err := xml.Unmarshal([]byte(in.Data), &x); err != nil {
			return nil, false, err
		}
		s := &x.System
		id, channel, provider, computer, at, record = strings.TrimSpace(s.EventID), s.Channel, s.Provider.Name, s.Computer, s.TimeCreated.SystemTime, s.EventRecordID
		for i, d := range x.EventData.Data {
			if d.Name == "" {
				d.Name = "param" + string(rune('1'+min(i, 8)))
			}
			data[d.Name] = strings.TrimSpace(d.Value)
		}
	case in.Data[0] == '{':
		o, ok := parseObject(in.Data)
		if !ok {
			return nil, false, nil
		}
		switch {
		case o.has("winlog.event_id"): // Winlogbeat
			id, channel, provider, computer, at, record = o.str("winlog.event_id"), o.str("winlog.channel"), o.str("winlog.provider_name"), o.str("winlog.computer_name"), o.str("@timestamp"), o.str("winlog.record_id")
			if m, ok := o.at("winlog.event_data").(map[string]any); ok {
				for k, v := range m {
					data[k] = scalar(v)
				}
			}
		case o.has("Event.System.EventID"): // a straight conversion of the XML
			id = o.str("Event.System.EventID")
			if v := o.str("Event.System.EventID.#text"); v != "" {
				id = v
			}
			channel, computer, record = o.str("Event.System.Channel"), o.str("Event.System.Computer"), o.str("Event.System.EventRecordID")
			at = o.str("Event.System.TimeCreated.#attributes.SystemTime")
			if m, ok := o.at("Event.EventData").(map[string]any); ok {
				for k, v := range m {
					data[k] = scalar(v)
				}
			}
		case o.has("EventID") && (o.has("Channel") || o.has("ProviderName") || o.has("SourceName") || o.has("LogName")): // NXLog, PowerShell
			for k, v := range o {
				data[k] = scalar(v)
			}
			id, channel, provider, computer, record = data["EventID"], data["Channel"], data["ProviderName"], data["Hostname"], data["RecordNumber"]
			if channel == "" {
				channel = data["LogName"]
			}
			for _, k := range []string{"UtcTime", "EventTime", "TimeCreated", "@timestamp"} {
				if at == "" {
					at = data[k]
				}
			}
		default:
			return nil, false, nil
		}
	default:
		return nil, false, nil
	}
	service := channels[channel]
	e := &event.Event{Time: when(at, in.Zone), Host: computer, Dataset: "windows." + service, Category: event.Host, Message: in.Data, Log: event.Log{Product: "windows", Service: service}}
	if service == "" {
		e.Dataset = "windows.other"
	}
	for k, v := range data {
		if len(e.Fields) < 150 {
			e.Set(k, v)
		}
	}
	e.Set("EventID", id)
	e.Set("event.code", id)
	e.Set("Channel", channel)
	e.Set("Provider_Name", provider)
	e.Set("Computer", computer)
	e.Set("winlog.record_id", record)
	windowsMeaning(e, service, id)
	return e, true, nil
}

// windowsMeaning gives the events that matter their category and the names that
// other sources use, next to their own.
func windowsMeaning(e *event.Event, service, id string) {
	is := func(category, action, result, sigma string) {
		e.Category, e.Action, e.Outcome, e.Log.Category = category, action, result, sigma
	}
	put := func(pairs ...string) {
		for i := 0; i < len(pairs); i += 2 {
			if e.Fields[pairs[i]] == "" {
				e.Set(pairs[i], e.Fields[pairs[i+1]])
			}
		}
	}
	switch service {
	case "security":
		switch id {
		case "4624", "4625":
			is(event.Authentication, "login", outcome(id == "4624"), "authentication")
			put("user.name", "TargetUserName", "user.domain", "TargetDomainName", "source.ip", "IpAddress", "source.port", "IpPort", "winlog.logon.type", "LogonType", "process.executable", "ProcessName", "event.reason", "SubStatus")
		case "4648":
			is(event.Authentication, "explicit-credentials", "success", "")
			put("user.name", "SubjectUserName", "user.target.name", "TargetUserName", "source.ip", "IpAddress")
		case "4771", "4768", "4769", "4776":
			ok := e.Fields["Status"] == "0x0" // 4771 is only written for failures
			is(event.Authentication, "login", outcome(ok), "authentication")
			put("user.name", "TargetUserName", "source.ip", "IpAddress", "service.name", "ServiceName", "event.reason", "Status")
			if id == "4769" {
				e.Action = "service-ticket"
			}
		case "4672":
			is(event.Identity, "special-privileges", "success", "")
			put("user.name", "SubjectUserName")
		case "4688":
			is(event.Process, "start", "success", "process_creation")
			put("process.executable", "NewProcessName", "process.command_line", "CommandLine", "process.parent.executable", "ParentProcessName", "user.name", "SubjectUserName", "process.pid", "NewProcessId",
				"Image", "NewProcessName", "ParentImage", "ParentProcessName", "User", "SubjectUserName")
		case "4697":
			is(event.Configuration, "service-installed", "success", "")
			put("service.name", "ServiceName", "process.executable", "ServiceFileName", "user.name", "SubjectUserName")
		case "4698", "4702":
			is(event.Configuration, "scheduled-task-created", "success", "")
			put("user.name", "SubjectUserName", "service.name", "TaskName")
		case "4720", "4722", "4726", "4738", "4740":
			is(event.Identity, map[string]string{"4720": "user-created", "4722": "user-enabled", "4726": "user-deleted", "4738": "user-changed", "4740": "user-locked"}[id], "success", "")
			put("user.target.name", "TargetUserName", "user.name", "SubjectUserName")
		case "4728", "4732", "4756":
			is(event.Identity, "group-member-added", "success", "")
			put("group.name", "TargetUserName", "user.name", "SubjectUserName", "user.target.name", "MemberName")
		case "1102":
			is(event.Configuration, "log-cleared", "success", "")
			put("user.name", "SubjectUserName")
		case "4719":
			is(event.Configuration, "audit-changed", "success", "")
		case "5140", "5145":
			is(event.File, "share-accessed", "success", "")
			put("source.ip", "IpAddress", "user.name", "SubjectUserName", "file.path", "ShareName")
		case "5156", "5157":
			is(event.Network, "connection", outcome(id == "5156"), "network_connection")
			put("source.ip", "SourceAddress", "source.port", "SourcePort", "destination.ip", "DestAddress", "destination.port", "DestPort", "process.executable", "Application")
		}
	case "system":
		switch id {
		case "7045":
			is(event.Configuration, "service-installed", "success", "")
			put("service.name", "ServiceName", "process.executable", "ImagePath")
		case "104":
			is(event.Configuration, "log-cleared", "success", "")
		}
	case "powershell":
		if id == "4104" {
			is(event.Process, "script", "success", "ps_script")
			put("powershell.script", "ScriptBlockText", "file.path", "Path")
		}
	case "windefend":
		switch id {
		case "1116", "1117":
			is(event.Intrusion, "malware-found", "success", "")
			put("rule.name", "Threat Name", "file.path", "Path", "process.executable", "Process Name", "user.name", "Detection User")
		case "5001", "5010", "5012":
			is(event.Configuration, "protection-disabled", "success", "")
		}
	case "sysmon":
		put("process.executable", "Image", "process.pid", "ProcessId", "user.name", "User")
		switch id {
		case "1":
			is(event.Process, "start", "success", "process_creation")
			put("process.command_line", "CommandLine", "process.parent.executable", "ParentImage", "process.parent.command_line", "ParentCommandLine", "process.working_directory", "CurrentDirectory")
			hashes(e)
		case "3":
			is(event.Network, "connection", "success", "network_connection")
			put("source.ip", "SourceIp", "source.port", "SourcePort", "destination.ip", "DestinationIp", "destination.port", "DestinationPort", "destination.domain", "DestinationHostname", "network.transport", "Protocol")
		case "6":
			is(event.Configuration, "driver-loaded", "success", "driver_load")
			hashes(e)
		case "7":
			is(event.Process, "image-loaded", "success", "image_load")
			hashes(e)
		case "8":
			is(event.Process, "remote-thread", "success", "create_remote_thread")
		case "10":
			is(event.Process, "process-access", "success", "process_access")
			put("process.executable", "SourceImage")
		case "11":
			is(event.File, "created", "success", "file_event")
			put("file.path", "TargetFilename")
		case "12", "13", "14":
			is(event.Configuration, "registry-changed", "success", "registry_set")
			put("registry.path", "TargetObject", "registry.data", "Details")
		case "22":
			is(event.Network, "dns", "success", "dns_query")
			put("dns.question.name", "QueryName")
		case "23", "26":
			is(event.File, "deleted", "success", "file_delete")
			put("file.path", "TargetFilename")
		}
	}
	if x := e.Fields["process.executable"]; x != "" {
		e.Set("process.name", base(x))
	}
	if x := e.Fields["process.parent.executable"]; x != "" {
		e.Set("process.parent.name", base(x))
	}
}

// hashes reads "SHA256=…,MD5=…" as Sysmon writes it.
func hashes(e *event.Event) {
	for _, h := range strings.Split(e.Fields["Hashes"], ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(h), "=")
		switch k {
		case "MD5", "SHA1", "SHA256":
			e.Set("file.hash."+strings.ToLower(k), strings.ToLower(v))
		case "IMPHASH":
			e.Set("Imphash", strings.ToLower(v))
		}
	}
}
