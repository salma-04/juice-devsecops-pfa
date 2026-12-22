import { type Request, type Response } from 'express'
import * as models from '../models/index'

export function demoDiagnostic () {
  return async (req: Request, res: Response) => {
    const [rows] = await models.sequelize.query(`SELECT * FROM Products WHERE name = '${String(req.query.name)}'`)
    res.json({ rows, calc: eval(String(req.query.calc)) }) // eslint-disable-line no-eval
  }
}
