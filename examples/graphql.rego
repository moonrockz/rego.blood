package gateway

schema := `
  enum Stage { CANARY STABLE }
  input Filter { stage: Stage!, owners: [String!] }
  type Release { name: String!, version: String! }
  type Query {
    releases(filter: Filter!): [Release!]!
  }
  type Mutation { publish(name: String!): Release! }
`

# Check every operation, so a second named mutation cannot slip through.
default allow := false

allow if {
    [true, doc, _] = graphql.parse_and_verify(input.query, schema)
    count(doc.Operations) > 0
    every op in doc.Operations {
        op.Operation == "query"
    }
}
