import AppKit
import Vision

let request = VNRecognizeTextRequest()
try VNImageRequestHandler(url: URL(fileURLWithPath: CommandLine.arguments[1])).perform([request])
for observation in request.results ?? [] {
    print(observation.topCandidates(1).first?.string ?? "")
}
