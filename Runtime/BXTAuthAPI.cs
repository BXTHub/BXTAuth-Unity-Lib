using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.IO;
using System.Net;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Text.RegularExpressions;
using UnityEngine;

namespace BXTAuth
{
    public class api : MonoBehaviour
    {
        public string name, ownerid, secret, version;
        private string sessionid;
        private bool initialized;
        private static string _cloudflareCachedIp = null;

        IEnumerator Error_ApplicationNotSetupCorrectly()
        {
            UnityEngine.Debug.LogError("Application is not setup correctly. Please check your name, ownerID and version.");
            yield return new WaitForSeconds(3);
            Application.Quit();
        }

        public api(string name, string ownerid, string secret, string version)
        {
            if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(ownerid) || string.IsNullOrWhiteSpace(version))
            {
                UnityEngine.Debug.LogError("Application is not setup correctly.");
            }
            this.name = name;
            this.ownerid = ownerid;
            this.secret = secret;
            this.version = version;
        }

        #region structures
        [DataContract]
        private class response_structure
        {
            [DataMember] public bool success { get; set; }
            [DataMember] public string sessionid { get; set; }
            [DataMember] public string contents { get; set; }
            [DataMember] public string response { get; set; }
            [DataMember] public string message { get; set; }
            [DataMember] public string download { get; set; }
            [DataMember(IsRequired = false, EmitDefaultValue = false)] public user_data_structure info { get; set; }
            [DataMember(IsRequired = false, EmitDefaultValue = false)] public app_data_structure appinfo { get; set; }
            [DataMember] public List<msg> messages { get; set; }
            [DataMember] public List<users> users { get; set; }
        }

        public class msg
        {
            public string message { get; set; }
            public string author { get; set; }
            public string timestamp { get; set; }
        }

        public class users
        {
            public string credential { get; set; }
        }

        [DataContract]
        private class user_data_structure
        {
            [DataMember] public string username { get; set; }
            [DataMember] public string ip { get; set; }
            [DataMember] public string hwid { get; set; }
            [DataMember] public string createdate { get; set; }
            [DataMember] public string lastlogin { get; set; }
            [DataMember] public List<Data> subscriptions { get; set; }
        }

        [DataContract]
        private class app_data_structure
        {
            [DataMember] public string numUsers { get; set; }
            [DataMember] public string numOnlineUsers { get; set; }
            [DataMember] public string numKeys { get; set; }
            [DataMember] public string version { get; set; }
            [DataMember] public string customerPanelLink { get; set; }
            [DataMember] public string downloadLink { get; set; }
        }
        #endregion

        private static string ResolveViaCloudflareDns(string host)
        {
            if (!string.IsNullOrEmpty(_cloudflareCachedIp)) return _cloudflareCachedIp;
            foreach (string dnsIp in new[] { "1.1.1.1", "1.0.0.1" })
            {
                try
                {
                    using (WebClient doh = new WebClient())
                    {
                        doh.Proxy = null;
                        doh.Headers.Add("Accept", "application/dns-json");
                        string json = doh.DownloadString($"https://{dnsIp}/dns-query?name={Uri.EscapeDataString(host)}&type=A");
                        var m = Regex.Match(json, "\"type\"\\s*:\\s*1[^}]*\"data\"\\s*:\\s*\"([0-9\\.]+)\"");
                        if (m.Success)
                        {
                            _cloudflareCachedIp = m.Groups[1].Value;
                            return _cloudflareCachedIp;
                        }
                    }
                }
                catch { }
            }
            return null;
        }

        public void init()
        {
            var values_to_upload = new NameValueCollection
            {
                ["type"] = "init",
                ["ver"] = version,
                ["name"] = name,
                ["ownerid"] = ownerid
            };

            var raw = req(values_to_upload);
            if (raw == "BXTAuth_Invalid")
            {
                UnityEngine.Debug.LogError("Application was not found.");
                return;
            }

            var json = response_decoder.string_to_generic<response_structure>(raw);
            load_response_struct(json);
            if (json.success)
            {
                load_app_data(json.appinfo);
                sessionid = json.sessionid;
                initialized = true;
            }
            else if (json.message == "invalidver")
            {
                app_data.downloadLink = json.download;
            }
        }

        public void register(string username, string pass, string key)
        {
            if (!initialized) { UnityEngine.Debug.LogError("Please initialize first."); return; }
            var values_to_upload = new NameValueCollection
            {
                ["type"] = "register",
                ["username"] = username,
                ["pass"] = pass,
                ["key"] = key,
                ["hwid"] = SystemInfo.deviceUniqueIdentifier,
                ["sessionid"] = sessionid,
                ["name"] = name,
                ["ownerid"] = ownerid
            };
            var json = response_decoder.string_to_generic<response_structure>(req(values_to_upload));
            load_response_struct(json);
            if (json.success) load_user_data(json.info);
        }

        public void login(string username, string pass)
        {
            if (!initialized) { UnityEngine.Debug.LogError("Please initialize first."); return; }
            var values_to_upload = new NameValueCollection
            {
                ["type"] = "login",
                ["username"] = username,
                ["pass"] = pass,
                ["hwid"] = SystemInfo.deviceUniqueIdentifier,
                ["sessionid"] = sessionid,
                ["name"] = name,
                ["ownerid"] = ownerid
            };
            var json = response_decoder.string_to_generic<response_structure>(req(values_to_upload));
            load_response_struct(json);
            if (json.success) load_user_data(json.info);
        }

        public void upgrade(string username, string key)
        {
            if (!initialized) { UnityEngine.Debug.LogError("Please initialize first."); return; }
            var values_to_upload = new NameValueCollection
            {
                ["type"] = "upgrade",
                ["username"] = username,
                ["key"] = key,
                ["sessionid"] = sessionid,
                ["name"] = name,
                ["ownerid"] = ownerid
            };
            var json = response_decoder.string_to_generic<response_structure>(req(values_to_upload));
            json.success = false;
            load_response_struct(json);
        }

        public void license(string key)
        {
            if (!initialized) { UnityEngine.Debug.LogError("Please initialize first."); return; }
            var values_to_upload = new NameValueCollection
            {
                ["type"] = "license",
                ["key"] = key,
                ["hwid"] = SystemInfo.deviceUniqueIdentifier,
                ["sessionid"] = sessionid,
                ["name"] = name,
                ["ownerid"] = ownerid
            };
            var json = response_decoder.string_to_generic<response_structure>(req(values_to_upload));
            load_response_struct(json);
            if (json.success) load_user_data(json.info);
        }

        public void check()
        {
            if (!initialized) return;
            var values_to_upload = new NameValueCollection
            {
                ["type"] = "check",
                ["sessionid"] = sessionid,
                ["name"] = name,
                ["ownerid"] = ownerid
            };
            var json = response_decoder.string_to_generic<response_structure>(req(values_to_upload));
            load_response_struct(json);
        }

        public string var(string varid)
        {
            if (!initialized) return null;
            var values_to_upload = new NameValueCollection
            {
                ["type"] = "var",
                ["varid"] = varid,
                ["sessionid"] = sessionid,
                ["name"] = name,
                ["ownerid"] = ownerid
            };
            var json = response_decoder.string_to_generic<response_structure>(req(values_to_upload));
            load_response_struct(json);
            return json.success ? json.message : null;
        }

        public void log(string message)
        {
            if (!initialized) return;
            var values_to_upload = new NameValueCollection
            {
                ["type"] = "log",
                ["pcuser"] = Environment.UserName,
                ["message"] = message,
                ["sessionid"] = sessionid,
                ["name"] = name,
                ["ownerid"] = ownerid
            };
            req(values_to_upload);
        }

        private static string req(NameValueCollection post_data)
        {
            try
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
                ResolveViaCloudflareDns("bxthub.com");
                using (WebClient client = new WebClient())
                {
                    client.Proxy = null;
                    client.Headers.Add("User-Agent", "BXTAuth");
                    var raw_response = client.UploadValues("https://bxthub.com/bxt-auth/api/1.2/", post_data);
                    return Encoding.UTF8.GetString(raw_response);
                }
            }
            catch (WebException webex)
            {
                var resp = webex.Response as HttpWebResponse;
                if (resp != null && resp.StatusCode == (HttpStatusCode)429)
                {
                    UnityEngine.Debug.LogError("You're connecting too fast. Please slow down.");
                }
                else
                {
                    UnityEngine.Debug.LogError("Connection failed: " + webex.Message);
                }
                return "";
            }
        }

        #region app_data
        public app_data_class app_data = new app_data_class();

        public class app_data_class
        {
            public string numUsers { get; set; }
            public string numOnlineUsers { get; set; }
            public string numKeys { get; set; }
            public string version { get; set; }
            public string customerPanelLink { get; set; }
            public string downloadLink { get; set; }
        }

        private void load_app_data(app_data_structure data)
        {
            if (data == null) return;
            app_data.numUsers = data.numUsers;
            app_data.numOnlineUsers = data.numOnlineUsers;
            app_data.numKeys = data.numKeys;
            app_data.version = data.version;
            app_data.customerPanelLink = data.customerPanelLink;
        }
        #endregion

        #region user_data
        public user_data_class user_data = new user_data_class();

        public class user_data_class
        {
            public string username { get; set; }
            public string ip { get; set; }
            public string hwid { get; set; }
            public string createdate { get; set; }
            public string lastlogin { get; set; }
            public List<Data> subscriptions { get; set; }
        }

        public class Data
        {
            public string subscription { get; set; }
            public string expiry { get; set; }
            public string timeleft { get; set; }
        }

        private void load_user_data(user_data_structure data)
        {
            if (data == null) return;
            user_data.username = data.username;
            user_data.ip = data.ip;
            user_data.hwid = data.hwid;
            user_data.createdate = data.createdate;
            user_data.lastlogin = data.lastlogin;
            user_data.subscriptions = data.subscriptions;
        }
        #endregion

        #region response_struct
        public response_class response = new response_class();

        public class response_class
        {
            public bool success { get; set; }
            public string message { get; set; }
        }

        private void load_response_struct(response_structure data)
        {
            if (data == null) return;
            response.success = data.success;
            response.message = data.message;
        }
        #endregion

        private json_wrapper response_decoder = new json_wrapper(new response_structure());
    }

    public class json_wrapper
    {
        private DataContractJsonSerializer serializer;
        private object current_object;

        public static bool is_serializable(Type to_check) =>
            to_check.IsSerializable || to_check.IsDefined(typeof(DataContractAttribute), true);

        public json_wrapper(object obj_to_work_with)
        {
            current_object = obj_to_work_with;
            var object_type = current_object.GetType();
            serializer = new DataContractJsonSerializer(object_type);
            if (!is_serializable(object_type))
                throw new Exception($"the object {current_object} isn't serializable");
        }

        public object string_to_object(string json)
        {
            var buffer = Encoding.UTF8.GetBytes(json);
            using (var mem_stream = new MemoryStream(buffer))
            {
                return serializer.ReadObject(mem_stream);
            }
        }

        public T string_to_generic<T>(string json) => (T)string_to_object(json);
    }
}
