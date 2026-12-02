import Foundation

struct MitMConfig: Codable, Equatable {
    var enabled: Bool
    var hostnames: [String]
}

struct URLRewriteRule: Codable, Identifiable, Equatable {
    var id: String
    var name: String
    var enabled: Bool
    var pattern: String
    var replacement: String
    var action: String
}

struct HeaderRewriteRule: Codable, Identifiable, Equatable {
    var id: String
    var name: String
    var enabled: Bool
    var scope: String
    var urlPattern: String
    var action: String
    var headerName: String
    var matchPattern: String?
    var value: String?
}

struct BodyRewriteRule: Codable, Identifiable, Equatable {
    var id: String
    var name: String
    var enabled: Bool
    var scope: String
    var urlPattern: String
    var mode: String
    var matchPattern: String
    var replacement: String
}

struct ScriptRule: Codable, Identifiable, Equatable {
    var id: String
    var name: String
    var enabled: Bool
    var type: String
    var urlPattern: String
    var requiresBody: Bool
    var maxSize: Int64?
    var timeoutMs: Int?
    var code: String
}

struct RuleSet: Codable, Equatable {
    var mitm: MitMConfig
    var urlRewrites: [URLRewriteRule]
    var headerRewrites: [HeaderRewriteRule]
    var bodyRewrites: [BodyRewriteRule]
    var scripts: [ScriptRule]

    static let empty = RuleSet(
        mitm: MitMConfig(enabled: true, hostnames: []),
        urlRewrites: [],
        headerRewrites: [],
        bodyRewrites: [],
        scripts: []
    )
}

struct CAInfo: Codable, Equatable {
    var commonName: String
    var fingerprint: String
    var notBefore: String
    var notAfter: String
    var serial: String
    var cachedHosts: Int
}

struct TrafficStats: Codable, Equatable {
    var totalRequests: Int64
    var mitmRequests: Int64
    var modifiedRequests: Int64
    var storedRecords: Int
}

struct CoreStatus: Codable {
    var running: Bool?
    var proxyPort: Int
    var uiPort: Int
    var mitmEnabled: Bool
    var ca: CAInfo
    var stats: TrafficStats
}

struct TrafficSummary: Codable, Identifiable, Equatable {
    var id: Int64
    var timestamp: String
    var method: String
    var scheme: String
    var host: String
    var url: String
    var statusCode: Int
    var durationMs: Int64
    var contentType: String
    var mitm: Bool
    var tunneled: Bool
    var modified: Bool
    var matchedRules: [String]?
    var responseSize: Int
    var error: String?
}

struct TrafficDetail: Codable, Identifiable {
    var id: Int64
    var timestamp: String
    var method: String
    var scheme: String
    var host: String
    var url: String
    var statusCode: Int
    var durationMs: Int64
    var contentType: String
    var mitm: Bool
    var tunneled: Bool
    var modified: Bool
    var matchedRules: [String]?
    var scriptLogs: [String]?
    var error: String?
    var responseSize: Int
    var origReqUrl: String?
    var origReqHeaders: [String: [String]]?
    var modReqHeaders: [String: [String]]?
    var origReqBody: String?
    var modReqBody: String?
    var origResHeaders: [String: [String]]?
    var modResHeaders: [String: [String]]?
    var origResBody: String?
    var modResBody: String?
    var bodyBinary: Bool?
    var bodyTruncated: Bool?
}

struct DryRunResult: Codable {
    var modified: Bool
    var matchedRules: [String]?
    var scriptLogs: [String]?
    var statusCode: Int?
    var body: String?
}
