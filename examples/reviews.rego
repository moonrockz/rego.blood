package kb.review

minimum := 2

deny contains finding if {
    some doc in input.documents
    doc.type == "Decision"
    actual := object.get(doc.fields, "reviews", 0)
    actual < minimum
    finding := {
        "path": doc.path,
        "message": sprintf("Found %d reviews, need %d.", [actual, minimum]),
    }
}

default valid := false

valid if count(deny) == 0
